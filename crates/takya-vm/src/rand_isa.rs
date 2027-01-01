//! Per-build ISA randomization derived from the protect master seed.

use sha2::{Digest, Sha256};

use crate::isa::OPCODE_COUNT;

/// Randomized encoding parameters for one protect invocation.
#[derive(Debug, Clone)]
pub struct IsaKeys {
    /// `encode[canonical] = on-disk opcode byte`.
    pub encode: [u8; 256],
    /// `decode[on-disk] = canonical`, or `0xff` if unused.
    pub decode: [u8; 256],
    /// Extra handler-table shuffle: `slot[canonical] = dispatch index`.
    pub handler_slot: [u8; 256],
    pub handler_inv: [u8; 256],
    pub reg_mask: u8,
    pub imm_mask: u32,
}

impl IsaKeys {
    pub fn from_master(master: &[u8; 32]) -> Self {
        let mut encode = [0u8; 256];
        let mut decode = [0xffu8; 256];
        let mut pool: Vec<u8> = (0..=255).collect();
        fisher_yates(&mut pool, master, b"takya-vm-opcode-v1");
        for canonical in 0..OPCODE_COUNT {
            let encoded = pool[canonical];
            encode[canonical] = encoded;
            decode[encoded as usize] = canonical as u8;
        }
        // Remaining canonical slots stay identity-mapped to unused high bytes
        // that decode as 0xff.
        for (canonical, slot) in encode.iter_mut().enumerate().skip(OPCODE_COUNT) {
            *slot = pool[canonical];
        }

        let mut handler_slot = [0u8; 256];
        let mut handler_inv = [0u8; 256];
        let mut handlers: Vec<u8> = (0..OPCODE_COUNT as u8).collect();
        fisher_yates(&mut handlers, master, b"takya-vm-handler-v1");
        for canonical in 0..OPCODE_COUNT {
            handler_slot[canonical] = handlers[canonical];
            handler_inv[handlers[canonical] as usize] = canonical as u8;
        }

        let masks = derive(master, b"takya-vm-masks-v1");
        Self {
            encode,
            decode,
            handler_slot,
            handler_inv,
            reg_mask: masks[0],
            imm_mask: u32::from_le_bytes(masks[1..5].try_into().unwrap()),
        }
    }

    pub fn encode_op(&self, canonical: u8) -> u8 {
        self.encode[canonical as usize]
    }

    pub fn decode_op(&self, encoded: u8) -> Option<u8> {
        let canonical = self.decode[encoded as usize];
        if canonical == 0xff {
            None
        } else {
            Some(canonical)
        }
    }

    pub fn encode_reg(&self, reg: u8) -> u8 {
        reg ^ self.reg_mask
    }

    pub fn decode_reg(&self, encoded: u8) -> u8 {
        encoded ^ self.reg_mask
    }

    pub fn encode_imm32(&self, value: u32) -> u32 {
        value ^ self.imm_mask
    }

    pub fn decode_imm32(&self, value: u32) -> u32 {
        value ^ self.imm_mask
    }

    /// Serialized ISA table stored next to the blobs (`TKIS`).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + 1 + 256 + 256 + 1 + 4);
        out.extend_from_slice(b"TKIS");
        out.push(1);
        out.extend_from_slice(&self.decode);
        out.extend_from_slice(&self.handler_inv);
        out.push(self.reg_mask);
        out.extend_from_slice(&self.imm_mask.to_le_bytes());
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 4 + 1 + 256 + 256 + 1 + 4 || &bytes[..4] != b"TKIS" || bytes[4] != 1 {
            return None;
        }
        let mut decode = [0u8; 256];
        decode.copy_from_slice(&bytes[5..261]);
        let mut handler_inv = [0u8; 256];
        handler_inv.copy_from_slice(&bytes[261..517]);
        let reg_mask = bytes[517];
        let imm_mask = u32::from_le_bytes(bytes[518..522].try_into().ok()?);
        let mut encode = [0u8; 256];
        let mut handler_slot = [0u8; 256];
        for (encoded, &canonical) in decode.iter().enumerate() {
            if canonical != 0xff {
                encode[canonical as usize] = encoded as u8;
            }
        }
        for (slot, &canonical) in handler_inv.iter().enumerate() {
            if (canonical as usize) < OPCODE_COUNT {
                handler_slot[canonical as usize] = slot as u8;
            }
        }
        Some(Self {
            encode,
            decode,
            handler_slot,
            handler_inv,
            reg_mask,
            imm_mask,
        })
    }
}

fn fisher_yates(items: &mut [u8], master: &[u8; 32], domain: &[u8]) {
    for i in (1..items.len()).rev() {
        let mut hasher = Sha256::new();
        hasher.update(master);
        hasher.update(domain);
        hasher.update((i as u32).to_le_bytes());
        let digest = hasher.finalize();
        let j = (u32::from_le_bytes(digest[..4].try_into().unwrap()) as usize) % (i + 1);
        items.swap(i, j);
    }
}

fn derive(master: &[u8; 32], domain: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(master);
    hasher.update(domain);
    hasher.finalize().into()
}

/// Derive the 32-byte VM bytecode key from the protect master.
pub fn vm_key(master: &[u8; 32]) -> [u8; 32] {
    derive(master, b"takya-vm-key-v1")
}

/// ISA seed. When signature binding supplies certificates, mix them in so the
/// opcode map differs per signed app.
pub fn isa_seed(master: &[u8; 32], bind_certs: &[[u8; 32]]) -> [u8; 32] {
    if bind_certs.is_empty() {
        return *master;
    }
    let mut hasher = Sha256::new();
    hasher.update(master);
    hasher.update(b"takya-vm-isa-bind-v1");
    for cert in bind_certs {
        hasher.update(cert);
    }
    hasher.finalize().into()
}
