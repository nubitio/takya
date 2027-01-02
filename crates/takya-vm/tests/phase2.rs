//! Phase-2 host tests: strings, arrays, fields, invokes and exceptions.

use std::collections::HashMap;

use takya_dex::build_stage1_ir;
use takya_vm::{
    ArrayKind, FieldKind, FieldRef, HostValue, InvokeKind, IsaKeys, MethodRef, Prim, VmError,
    VmHost, execute_with_host, translate_method,
};

struct Obj {
    kind: Kind,
}

enum Kind {
    Str(Vec<u16>),
    IntArray(Vec<i32>),
    Instance {
        class: String,
        fields: HashMap<String, u64>,
    },
    Class(String),
    Exc(String),
}

struct MockHost {
    heap: Vec<Option<Obj>>,
    statics: HashMap<String, u64>,
}

impl MockHost {
    fn new() -> Self {
        Self {
            heap: vec![None],
            statics: HashMap::new(),
        }
    }

    fn alloc(&mut self, kind: Kind) -> u64 {
        self.heap.push(Some(Obj { kind }));
        (self.heap.len() - 1) as u64
    }

    fn get(&self, handle: u64) -> Result<&Obj, VmError> {
        if handle == 0 {
            return Err(VmError::NullPointer);
        }
        self.heap
            .get(handle as usize)
            .and_then(|slot| slot.as_ref())
            .ok_or_else(|| VmError::Host("bad handle".into()))
    }
}

impl VmHost for MockHost {
    fn const_string(&mut self, units: &[u16]) -> Result<u64, VmError> {
        Ok(self.alloc(Kind::Str(units.to_vec())))
    }
    fn const_class(&mut self, desc: &str) -> Result<u64, VmError> {
        Ok(self.alloc(Kind::Class(desc.to_string())))
    }
    fn new_instance(&mut self, desc: &str) -> Result<u64, VmError> {
        Ok(self.alloc(Kind::Instance {
            class: desc.to_string(),
            fields: HashMap::new(),
        }))
    }
    fn new_array(&mut self, desc: &str, size: i32) -> Result<u64, VmError> {
        if size < 0 {
            return Err(VmError::NegativeArraySize(size));
        }
        if desc != "[I" {
            return Err(VmError::Unsupported(desc.into()));
        }
        Ok(self.alloc(Kind::IntArray(vec![0; size as usize])))
    }
    fn array_length(&mut self, array: u64) -> Result<i32, VmError> {
        match &self.get(array)?.kind {
            Kind::IntArray(items) => Ok(items.len() as i32),
            _ => Err(VmError::Host("not an array".into())),
        }
    }
    fn aget(&mut self, array: u64, index: i32, _kind: ArrayKind) -> Result<u64, VmError> {
        let len = self.array_length(array)?;
        if index < 0 || index >= len {
            return Err(VmError::ArrayIndex { index, length: len });
        }
        match &self.get(array)?.kind {
            Kind::IntArray(items) => Ok(items[index as usize] as u32 as u64),
            _ => Err(VmError::Host("not an array".into())),
        }
    }
    fn aput(
        &mut self,
        array: u64,
        index: i32,
        _kind: ArrayKind,
        value: u64,
    ) -> Result<(), VmError> {
        let len = self.array_length(array)?;
        if index < 0 || index >= len {
            return Err(VmError::ArrayIndex { index, length: len });
        }
        match &mut self.heap[array as usize].as_mut().unwrap().kind {
            Kind::IntArray(items) => {
                items[index as usize] = value as i32;
                Ok(())
            }
            _ => Err(VmError::Host("not an array".into())),
        }
    }
    fn fill_array(&mut self, array: u64, width: u16, data: &[u8]) -> Result<(), VmError> {
        let count = data.len() / width as usize;
        for i in 0..count {
            let at = i * width as usize;
            let value = i32::from_le_bytes(data[at..at + 4].try_into().unwrap());
            self.aput(array, i as i32, ArrayKind::Int, value as u32 as u64)?;
        }
        Ok(())
    }
    fn iget(&mut self, obj: u64, field: &FieldRef, _kind: FieldKind) -> Result<u64, VmError> {
        match &self.get(obj)?.kind {
            Kind::Instance { fields, .. } => Ok(*fields.get(&field.name).unwrap_or(&0)),
            _ => Err(VmError::Host("not an instance".into())),
        }
    }
    fn iput(
        &mut self,
        obj: u64,
        field: &FieldRef,
        _kind: FieldKind,
        value: u64,
    ) -> Result<(), VmError> {
        match &mut self.heap[obj as usize].as_mut().unwrap().kind {
            Kind::Instance { fields, .. } => {
                fields.insert(field.name.clone(), value);
                Ok(())
            }
            _ => Err(VmError::Host("not an instance".into())),
        }
    }
    fn sget(&mut self, field: &FieldRef, _kind: FieldKind) -> Result<u64, VmError> {
        Ok(*self.statics.get(&field.name).unwrap_or(&0))
    }
    fn sput(&mut self, field: &FieldRef, _kind: FieldKind, value: u64) -> Result<(), VmError> {
        self.statics.insert(field.name.clone(), value);
        Ok(())
    }
    fn invoke(
        &mut self,
        _kind: InvokeKind,
        method: &MethodRef,
        args: &[u64],
    ) -> Result<HostValue, VmError> {
        if method.name == "length" {
            let units = match &self.get(args[0])?.kind {
                Kind::Str(units) => units.len() as u64,
                _ => return Err(VmError::Host("length on non-string".into())),
            };
            return Ok(HostValue {
                kind: Prim::Int,
                bits: units,
            });
        }
        Ok(HostValue {
            kind: method.ret,
            bits: 0,
        })
    }
    fn check_cast(&mut self, obj: u64, desc: &str) -> Result<(), VmError> {
        if self.is_instance(obj, desc)? {
            Ok(())
        } else {
            Err(VmError::ClassCast(desc.into()))
        }
    }
    fn instance_of(&mut self, obj: u64, desc: &str) -> Result<bool, VmError> {
        self.is_instance(obj, desc)
    }
    fn throw_object(&mut self, _obj: u64) -> Result<(), VmError> {
        Err(VmError::Thrown)
    }
    fn monitor_enter(&mut self, obj: u64) -> Result<(), VmError> {
        let _ = self.get(obj)?;
        Ok(())
    }
    fn monitor_exit(&mut self, obj: u64) -> Result<(), VmError> {
        let _ = self.get(obj)?;
        Ok(())
    }
    fn exception_for(&mut self, err: &VmError) -> Result<u64, VmError> {
        Ok(self.alloc(Kind::Exc(err.to_string())))
    }
    fn is_instance(&mut self, obj: u64, desc: &str) -> Result<bool, VmError> {
        if obj == 0 {
            return Ok(false);
        }
        Ok(match &self.get(obj)?.kind {
            Kind::Str(_) => desc == "Ljava/lang/String;" || desc == "Ljava/lang/Object;",
            Kind::Class(name) => desc == "Ljava/lang/Class;" || name == desc,
            Kind::Instance { class, .. } => class == desc || desc == "Ljava/lang/Object;",
            Kind::Exc(msg) => {
                let _ = msg;
                desc.contains("Exception") || desc == "Ljava/lang/Object;"
            }
            Kind::IntArray(_) => desc == "[I",
        })
    }
}

fn code(registers: u16, ins: u16, insns: Vec<u16>) -> takya_dex::CodeItem {
    takya_dex::CodeItem {
        registers_size: registers,
        ins_size: ins,
        outs_size: 2,
        debug_info: None,
        insns,
        tries: vec![],
        handlers: vec![],
    }
}

#[test]
fn const_string_and_array_round_trip() {
    let dex = build_stage1_ir();
    let hello = dex
        .strings
        .iter()
        .position(|s| s.to_string_lossy() == "hello-takya")
        .unwrap() as u16;
    // const-string v0, hello; return-object v0
    let body = code(1, 0, vec![0x001a, hello, 0x0011]);
    let isa = IsaKeys::from_master(&[7u8; 32]);
    let blob = translate_method(1, &dex, &body, "L", true, &isa).unwrap();
    assert_eq!(blob.strings.len(), 1);
    let vault = takya_vm::VmVault {
        isa,
        encrypted: false,
        methods: vec![blob],
    };
    let mut host = MockHost::new();
    let value = execute_with_host(&vault, 1, &[], &mut host).unwrap();
    match &host.get(value.bits).unwrap().kind {
        Kind::Str(units) => assert_eq!(String::from_utf16_lossy(units), "hello-takya"),
        _ => panic!("expected string"),
    }
}

#[test]
fn narrow_array_elements_widen_as_their_type() {
    // A host may return only the bits of the element: 0xff from a byte[] is -1, from a
    // char[] it is 255.
    let dex = build_stage1_ir();
    let isa = IsaKeys::from_master(&[7u8; 32]);
    let read = |opcode: u16, stored: i32| {
        // aget-<kind> v0, v1, v2; return v0 with v1 = array, v2 = index
        let body = code(3, 2, vec![opcode, 0x0201, 0x000f]);
        let blob = translate_method(1, &dex, &body, "ILI", true, &isa).unwrap();
        let vault = takya_vm::VmVault {
            isa: isa.clone(),
            encrypted: false,
            methods: vec![blob],
        };
        let mut host = MockHost::new();
        let array = host.new_array("[I", 1).unwrap();
        host.aput(array, 0, ArrayKind::Int, stored as u32 as u64)
            .unwrap();
        execute_with_host(&vault, 1, &[array, 0], &mut host)
            .unwrap()
            .bits as u32 as i32
    };
    assert_eq!(read(0x0048, 0xff), -1, "aget-byte");
    assert_eq!(read(0x0048, 0x7f), 127, "aget-byte");
    assert_eq!(read(0x004a, 0xffff), -1, "aget-short");
    assert_eq!(read(0x0049, 0xffff), 65535, "aget-char");
    assert_eq!(read(0x0047, 1), 1, "aget-boolean");
    assert_eq!(read(0x0044, -5), -5, "aget");
}

#[test]
fn array_bounds_and_negative_size() {
    let mut host = MockHost::new();
    assert!(matches!(
        host.new_array("[I", -1),
        Err(VmError::NegativeArraySize(-1))
    ));
    let array = host.new_array("[I", 2).unwrap();
    host.aput(array, 1, ArrayKind::Int, 9).unwrap();
    assert_eq!(host.aget(array, 1, ArrayKind::Int).unwrap(), 9);
    assert!(matches!(
        host.aget(array, 2, ArrayKind::Int),
        Err(VmError::ArrayIndex {
            index: 2,
            length: 2
        })
    ));
}

#[test]
fn greet_translates_with_try_catch() {
    let dex = build_stage1_ir();
    let greet = dex
        .classes
        .iter()
        .find(|c| dex.type_descriptor(c.class_idx).as_deref() == Some("Ltakya/fixtures/Stage1;"))
        .unwrap()
        .class_data
        .as_ref()
        .unwrap()
        .virtual_methods
        .iter()
        .find(|m| {
            dex.string_lossy(dex.methods[m.method_idx as usize].name_idx)
                .as_deref()
                == Some("greet")
        })
        .unwrap();
    let shorty = {
        let proto = dex.methods[greet.method_idx as usize].proto_idx;
        dex.string_lossy(dex.protos[proto as usize].shorty_idx)
            .unwrap()
    };
    let isa = IsaKeys::from_master(&[3u8; 32]);
    let blob = translate_method(1, &dex, greet.code.as_ref().unwrap(), &shorty, false, &isa)
        .expect("greet is in the phase-2 subset");
    assert!(!blob.tries.is_empty());
    assert!(blob.args.first() == Some(&Prim::Object));
    let vault = takya_vm::VmVault {
        isa,
        encrypted: false,
        methods: vec![blob],
    };
    let mut host = MockHost::new();
    let thiz = host.new_instance("Ltakya/fixtures/Stage1;").unwrap();
    let value = execute_with_host(&vault, 1, &[thiz, 0], &mut host).unwrap();
    match &host.get(value.bits).unwrap().kind {
        Kind::Str(units) => assert_eq!(String::from_utf16_lossy(units), "hello-takya"),
        _ => panic!("greet should return the string"),
    }
}

#[test]
fn try_catch_handles_division_by_zero() {
    let mut dex = build_stage1_ir();
    let catch_ty = dex.intern_type("Ljava/lang/ArithmeticException;");
    // div-int v0, v0, v1; return v0; handler: const/4 v0, #7; return v0
    let body = takya_dex::CodeItem {
        registers_size: 2,
        ins_size: 2,
        outs_size: 0,
        debug_info: None,
        insns: vec![0x0093, 0x0100, 0x000f, 0x7012, 0x000f],
        tries: vec![takya_dex::TryItem {
            start_addr: 0,
            insn_count: 2,
            handler_idx: 0,
        }],
        handlers: vec![takya_dex::CatchHandler {
            typed: vec![(catch_ty, 3)],
            catch_all: None,
        }],
    };
    let isa = IsaKeys::from_master(&[5u8; 32]);
    let blob = translate_method(1, &dex, &body, "III", true, &isa).unwrap();
    assert_eq!(blob.tries.len(), 1);
    let vault = takya_vm::VmVault {
        isa,
        encrypted: false,
        methods: vec![blob],
    };
    let mut host = MockHost::new();
    let caught = execute_with_host(&vault, 1, &[8, 0], &mut host).unwrap();
    assert_eq!(caught.as_i32(), 7);
    let ok = execute_with_host(&vault, 1, &[8, 2], &mut host).unwrap();
    assert_eq!(ok.as_i32(), 4);
}

#[test]
fn signature_binding_changes_isa_seed() {
    let master = [9u8; 32];
    let plain = takya_vm::isa_seed(&master, &[]);
    let bound = takya_vm::isa_seed(&master, &[[1u8; 32]]);
    assert_eq!(plain, master);
    assert_ne!(plain, bound);
    assert_ne!(
        IsaKeys::from_master(&plain).encode,
        IsaKeys::from_master(&bound).encode
    );
}
