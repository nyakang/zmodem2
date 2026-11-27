// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2023-2025 Jarkko Sakkinen <jarkko.sakkinen@iki.fi>

/// Computes the CRC-16-XMODEM checksum.
#[must_use]
pub const fn crc16_xmodem(data: &[u8]) -> u16 {
    let mut crc: u16 = 0x0000;
    let mut i = 0;
    while i < data.len() {
        crc = crc16_update(crc, data[i]);
        i += 1;
    }
    crc
}

/// Computes the CRC-32-ISO-HDLC checksum.
#[must_use]
pub const fn crc32_iso_hdlc(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    let mut i = 0;
    while i < data.len() {
        crc = crc32_update(crc, data[i]);
        i += 1;
    }
    !crc
}

/// A stateful, iterative CRC-16-XMODEM calculator.
pub struct Crc16 {
    crc: u16,
}

impl Crc16 {
    /// Creates a new CRC-16 calculator.
    #[must_use]
    pub const fn new() -> Self {
        Self { crc: 0x0000 }
    }

    /// Updates the CRC state with a slice of bytes.
    pub fn update(&mut self, data: &[u8]) {
        for &byte in data {
            self.update_byte(byte);
        }
    }

    /// Updates the CRC state with a single byte.
    pub fn update_byte(&mut self, byte: u8) {
        self.crc = crc16_update(self.crc, byte);
    }

    /// Finalizes the CRC calculation and returns the checksum.
    #[must_use]
    pub const fn finalize(&self) -> u16 {
        self.crc
    }
}

/// A stateful, iterative CRC-32-ISO-HDLC calculator.
pub struct Crc32 {
    crc: u32,
}

impl Crc32 {
    /// Creates a new CRC-32 calculator.
    #[must_use]
    pub const fn new() -> Self {
        Self { crc: 0xFFFF_FFFF }
    }

    /// Updates the CRC state with a slice of bytes.
    pub fn update(&mut self, data: &[u8]) {
        for &byte in data {
            self.update_byte(byte);
        }
    }

    /// Updates the CRC state with a single byte.
    pub fn update_byte(&mut self, byte: u8) {
        self.crc = crc32_update(self.crc, byte);
    }

    /// Finalizes the CRC calculation and returns the checksum.
    #[must_use]
    pub const fn finalize(&self) -> u32 {
        !self.crc
    }
}

// Generate the tables at compile time to keep the heapless/no_std and const
// APIs. The wire polynomials, initial states and final XORs are unchanged.
const CRC16_TABLE: [u16; 256] = {
    let mut table = [0; 256];
    let mut byte = 0u8;
    loop {
        table[byte as usize] = crc16_bitwise(0, byte);
        if byte == u8::MAX {
            break;
        }
        byte += 1;
    }
    table
};

const CRC32_TABLE: [u32; 256] = {
    let mut table = [0; 256];
    let mut byte = 0u8;
    loop {
        table[byte as usize] = crc32_bitwise(0, byte);
        if byte == u8::MAX {
            break;
        }
        byte += 1;
    }
    table
};

/// Performs a single byte update for CRC-16-XMODEM.
const fn crc16_update(crc: u16, byte: u8) -> u16 {
    (crc << 8) ^ CRC16_TABLE[((crc >> 8) ^ byte as u16) as usize]
}

/// Performs a single byte update for CRC-32-ISO-HDLC.
const fn crc32_update(crc: u32, byte: u8) -> u32 {
    (crc >> 8) ^ CRC32_TABLE[((crc ^ byte as u32) & 0xff) as usize]
}

const fn crc16_bitwise(mut crc: u16, byte: u8) -> u16 {
    crc ^= (byte as u16) << 8;
    let mut i = 0;
    while i < 8 {
        if (crc & 0x8000) != 0 {
            crc = (crc << 1) ^ 0x1021;
        } else {
            crc <<= 1;
        }
        i += 1;
    }
    crc
}

const fn crc32_bitwise(mut crc: u32, byte: u8) -> u32 {
    crc ^= byte as u32;
    let mut i = 0;
    while i < 8 {
        if (crc & 1) != 0 {
            crc = (crc >> 1) ^ 0xEDB8_8320;
        } else {
            crc >>= 1;
        }
        i += 1;
    }
    crc
}

#[cfg(test)]
mod tests {
    use super::{
        Crc16, Crc32, crc16_bitwise, crc16_update, crc16_xmodem, crc32_bitwise, crc32_iso_hdlc,
        crc32_update,
    };

    #[test]
    fn standard_check_values_remain_const_evaluable() {
        const CRC16: u16 = crc16_xmodem(b"123456789");
        const CRC32: u32 = crc32_iso_hdlc(b"123456789");
        assert_eq!(CRC16, 0x31c3);
        assert_eq!(CRC32, 0xcbf4_3926);
        assert_eq!(crc16_xmodem(b""), 0);
        assert_eq!(crc32_iso_hdlc(b""), 0);
    }

    #[test]
    fn every_byte_matches_bitwise_updates_across_crc_states() {
        for byte in 0..=u8::MAX {
            for state in [0, 1, 0x1021, 0x8000, 0x5555, 0xaaaa, u16::MAX] {
                assert_eq!(crc16_update(state, byte), crc16_bitwise(state, byte));
            }
            for state in [
                0,
                1,
                0xedb8_8320,
                0x8000_0000,
                0x5555_5555,
                0xaaaa_aaaa,
                u32::MAX,
            ] {
                assert_eq!(crc32_update(state, byte), crc32_bitwise(state, byte));
            }
        }
    }

    #[test]
    fn fragmented_binary_payload_matches_bitwise_checksums() {
        let mut data = [0u8; 4099];
        let mut seed = 0x1234_5678u32;
        for byte in &mut data {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            *byte = seed.to_le_bytes()[0];
        }
        let expected16 = data.iter().fold(0, |crc, &byte| crc16_bitwise(crc, byte));
        let expected32 = !data
            .iter()
            .fold(u32::MAX, |crc, &byte| crc32_bitwise(crc, byte));
        for chunk_size in [1, 3, 255, 1024, 4099] {
            let mut crc16 = Crc16::new();
            let mut crc32 = Crc32::new();
            for chunk in data.chunks(chunk_size) {
                crc16.update(chunk);
                crc32.update(chunk);
            }
            assert_eq!(crc16.finalize(), expected16);
            assert_eq!(crc32.finalize(), expected32);
        }
        assert_eq!(crc16_xmodem(&data), expected16);
        assert_eq!(crc32_iso_hdlc(&data), expected32);
    }
}
