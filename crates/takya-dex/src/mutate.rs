use crate::error::{DexError, Result};
use crate::ir::DexFile;
use crate::mutf8::DexString;
use crate::opcodes::{is_const_string, walk_instructions};

impl DexFile {
    /// Intern a string, returning its current (pre-canonicalization) index.
    pub fn intern_string(&mut self, text: &str) -> u32 {
        let candidate = DexString::from_utf8(text);
        if let Some(idx) = self
            .strings
            .iter()
            .position(|s| s.mutf8 == candidate.mutf8 && s.utf16_size == candidate.utf16_size)
        {
            return idx as u32;
        }
        self.strings.push(candidate);
        (self.strings.len() - 1) as u32
    }

    /// Insert a new string into the pool. The writer reorders `string_ids` and remaps references.
    pub fn insert_string(&mut self, text: &str) -> u32 {
        self.intern_string(text)
    }

    /// Replace every `const-string` / `const-string/jumbo` whose literal equals `from`.
    /// Returns the number of rewritten instructions.
    pub fn replace_const_string(&mut self, from: &str, to: &str) -> Result<usize> {
        let from_s = DexString::from_utf8(from);
        let Some(old_idx) = self.strings.iter().position(|s| s.mutf8 == from_s.mutf8) else {
            return Ok(0);
        };
        let new_idx = self.intern_string(to);
        if new_idx > 0xffff {
            return Err(DexError::Mutation(
                "const-string replacement requires jumbo promotion beyond stage-1 limits".into(),
            ));
        }
        let mut rewritten = 0usize;
        for class in &mut self.classes {
            let Some(data) = &mut class.class_data else {
                continue;
            };
            for method in data
                .direct_methods
                .iter_mut()
                .chain(data.virtual_methods.iter_mut())
            {
                let Some(code) = &mut method.code else {
                    continue;
                };
                let decoded = walk_instructions(&code.insns)?;
                for insn in decoded {
                    if !is_const_string(insn.opcode) {
                        continue;
                    }
                    if insn.index == Some(old_idx as u32) {
                        let pc = insn.pc as usize;
                        if insn.opcode == 0x1a {
                            code.insns[pc + 1] = new_idx as u16;
                        } else {
                            code.insns[pc + 1] = (new_idx & 0xffff) as u16;
                            code.insns[pc + 2] = (new_idx >> 16) as u16;
                        }
                        rewritten += 1;
                    }
                }
            }
        }
        Ok(rewritten)
    }
}

/// Semantic equivalence used after round-trip: tables, classes and instruction streams.
pub fn semantically_equivalent(a: &DexFile, b: &DexFile) -> bool {
    if a.strings.len() != b.strings.len()
        || a.types.len() != b.types.len()
        || a.protos.len() != b.protos.len()
        || a.fields.len() != b.fields.len()
        || a.methods.len() != b.methods.len()
        || a.classes.len() != b.classes.len()
    {
        return false;
    }
    let a_strings: Vec<_> = a.strings.iter().map(|s| s.mutf8.clone()).collect();
    let b_strings: Vec<_> = b.strings.iter().map(|s| s.mutf8.clone()).collect();
    if a_strings != b_strings {
        return false;
    }
    for (ca, cb) in a.classes.iter().zip(b.classes.iter()) {
        if a.type_descriptor(ca.class_idx) != b.type_descriptor(cb.class_idx) {
            return false;
        }
        match (&ca.class_data, &cb.class_data) {
            (None, None) => {}
            (Some(da), Some(db)) => {
                if da.direct_methods.len() != db.direct_methods.len()
                    || da.virtual_methods.len() != db.virtual_methods.len()
                {
                    return false;
                }
                for (ma, mb) in da
                    .direct_methods
                    .iter()
                    .chain(da.virtual_methods.iter())
                    .zip(db.direct_methods.iter().chain(db.virtual_methods.iter()))
                {
                    match (&ma.code, &mb.code) {
                        (None, None) => {}
                        (Some(ca), Some(cb)) => {
                            if ca.insns != cb.insns
                                || ca.registers_size != cb.registers_size
                                || ca.tries.len() != cb.tries.len()
                            {
                                return false;
                            }
                        }
                        _ => return false,
                    }
                }
            }
            _ => return false,
        }
    }
    true
}
