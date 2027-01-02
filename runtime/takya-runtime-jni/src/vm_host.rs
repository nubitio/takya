//! JNI implementation of the Takya VM object host.

use std::collections::HashMap;

use jni::JNIEnv;
use jni::objects::{JClass, JObject, JValue};
use jni::sys::{jobject, jvalue};
use takya_vm::{
    ArrayKind, FieldKind, FieldRef, HostValue, InvokeKind, MethodRef, Prim, Result, VmError, VmHost,
};

/// Per-call JNI host. Handles are 1-based indexes into `locals`; `0` is null.
pub struct JniHost<'a, 'local> {
    env: &'a mut JNIEnv<'local>,
    locals: Vec<jobject>,
    classes: HashMap<String, jni::objects::GlobalRef>,
    pending: Option<jobject>,
}

impl<'a, 'local> JniHost<'a, 'local> {
    pub fn new(env: &'a mut JNIEnv<'local>) -> Self {
        Self {
            env,
            locals: Vec::new(),
            classes: HashMap::new(),
            pending: None,
        }
    }

    pub fn import_object(&mut self, obj: &JObject) -> Result<u64> {
        if obj.is_null() {
            return Ok(0);
        }
        let local = self
            .env
            .new_local_ref(obj)
            .map_err(|e| VmError::Host(e.to_string()))?;
        Ok(self.push_local(local.as_raw()))
    }

    pub fn export_object(&self, handle: u64) -> JObject<'local> {
        if handle == 0 {
            return JObject::null();
        }
        let raw = self
            .locals
            .get((handle - 1) as usize)
            .copied()
            .unwrap_or(std::ptr::null_mut());
        unsafe { JObject::from_raw(raw) }
    }

    pub fn take_pending(&mut self) -> Option<JObject<'local>> {
        self.pending
            .take()
            .map(|raw| unsafe { JObject::from_raw(raw) })
    }

    fn push_local(&mut self, raw: jobject) -> u64 {
        if raw.is_null() {
            return 0;
        }
        self.locals.push(raw);
        self.locals.len() as u64
    }

    fn obj(&self, handle: u64) -> Result<JObject<'local>> {
        if handle == 0 {
            return Err(VmError::NullPointer);
        }
        let raw = self
            .locals
            .get((handle - 1) as usize)
            .copied()
            .ok_or_else(|| VmError::Host("stale VM object handle".into()))?;
        Ok(unsafe { JObject::from_raw(raw) })
    }

    fn class_of(&mut self, desc: &str) -> Result<JClass<'local>> {
        if let Some(global) = self.classes.get(desc) {
            let local = self
                .env
                .new_local_ref(global.as_obj())
                .map_err(|e| VmError::Host(e.to_string()))?;
            return Ok(JClass::from(local));
        }
        let name = jni_class_name(desc);
        let class = match self.env.find_class(&name) {
            Ok(class) => class,
            Err(e) => return Err(self.raised(format!("FindClass {name}: {e}"))),
        };
        self.check_exception()?;
        let global = self
            .env
            .new_global_ref(&class)
            .map_err(|e| VmError::Host(e.to_string()))?;
        self.classes.insert(desc.to_string(), global);
        Ok(class)
    }

    /// The error of a JNI call that failed. When the call raised a Java exception (the callee
    /// threw, or a class, method or field does not exist at run time) that exception is the
    /// error: it is taken out of the JNI environment, where it would abort the next call, and
    /// handed to the interpreter so that a `catch` or the caller of the method sees it.
    fn raised(&mut self, error: impl std::fmt::Display) -> VmError {
        match self.check_exception() {
            Err(thrown) => thrown,
            Ok(()) => VmError::Host(error.to_string()),
        }
    }

    fn check_exception(&mut self) -> Result<()> {
        let pending = self
            .env
            .exception_check()
            .map_err(|e| VmError::Host(e.to_string()))?;
        if !pending {
            return Ok(());
        }
        let thrown = self
            .env
            .exception_occurred()
            .map_err(|e| VmError::Host(e.to_string()))?;
        let _ = self.env.exception_clear();
        let handle = self.import_object(&thrown)?;
        self.pending = Some(self.export_object(handle).as_raw());
        Err(VmError::Thrown)
    }

    /// The element type of a primitive array, the first of `candidates` it is an instance of.
    /// JNI has one set of region functions per element type and the wrong one is undefined
    /// behaviour: CheckJNI aborts the process, and without it an `int` read of a `byte[]`
    /// returns four elements as one. The instruction narrows the type down (`aget` reads an
    /// `int[]` or a `float[]`) and the array itself decides.
    fn elem_of(&mut self, array: &JObject, candidates: &[Elem]) -> Result<Elem> {
        for &elem in candidates {
            let desc = elem.array_desc();
            if !self.classes.contains_key(desc) {
                self.class_of(desc)?;
            }
            let class = <&JClass>::from(self.classes[desc].as_obj());
            let matches = self
                .env
                .is_instance_of(array, class)
                .map_err(|e| VmError::Host(e.to_string()))?;
            if matches {
                return Ok(elem);
            }
        }
        Err(VmError::Host(
            "the array's element type does not match the instruction".into(),
        ))
    }

    fn field_sig(kind: FieldKind, declared: &str) -> String {
        match kind {
            FieldKind::Wide if declared == "D" => "D".into(),
            FieldKind::Wide => "J".into(),
            FieldKind::Object => declared.to_string(),
            FieldKind::Boolean => "Z".into(),
            FieldKind::Byte => "B".into(),
            FieldKind::Char => "C".into(),
            FieldKind::Short => "S".into(),
            FieldKind::Int => {
                if matches!(declared, "Z" | "B" | "C" | "S" | "I" | "F") {
                    declared.to_string()
                } else {
                    "I".into()
                }
            }
        }
    }
}

impl VmHost for JniHost<'_, '_> {
    fn const_string(&mut self, units: &[u16]) -> Result<u64> {
        let text = String::from_utf16_lossy(units);
        let s = self
            .env
            .new_string(text)
            .map_err(|e| VmError::Host(e.to_string()))?;
        self.check_exception()?;
        Ok(self.push_local(s.as_raw()))
    }

    fn const_class(&mut self, desc: &str) -> Result<u64> {
        if desc.len() == 1 {
            let boxed = match desc {
                "Z" => "java/lang/Boolean",
                "B" => "java/lang/Byte",
                "C" => "java/lang/Character",
                "S" => "java/lang/Short",
                "I" => "java/lang/Integer",
                "J" => "java/lang/Long",
                "F" => "java/lang/Float",
                "D" => "java/lang/Double",
                "V" => "java/lang/Void",
                _ => return Err(VmError::Host(format!("bad primitive class {desc}"))),
            };
            let class = self
                .env
                .find_class(boxed)
                .map_err(|e| VmError::Host(e.to_string()))?;
            let ty = self
                .env
                .get_static_field(&class, "TYPE", "Ljava/lang/Class;")
                .map_err(|e| VmError::Host(e.to_string()))?;
            self.check_exception()?;
            let obj = ty.l().map_err(|e| VmError::Host(e.to_string()))?;
            return Ok(self.push_local(obj.as_raw()));
        }
        let class = self.class_of(desc)?;
        Ok(self.push_local(class.as_raw()))
    }

    fn new_instance(&mut self, desc: &str) -> Result<u64> {
        let class = self.class_of(desc)?;
        let obj = self
            .env
            .alloc_object(&class)
            .map_err(|e| VmError::Host(e.to_string()))?;
        self.check_exception()?;
        Ok(self.push_local(obj.as_raw()))
    }

    fn new_array(&mut self, desc: &str, size: i32) -> Result<u64> {
        if size < 0 {
            return Err(VmError::NegativeArraySize(size));
        }
        let raw = match desc {
            "[Z" => self.env.new_boolean_array(size).map(|a| a.as_raw()),
            "[B" => self.env.new_byte_array(size).map(|a| a.as_raw()),
            "[C" => self.env.new_char_array(size).map(|a| a.as_raw()),
            "[S" => self.env.new_short_array(size).map(|a| a.as_raw()),
            "[I" => self.env.new_int_array(size).map(|a| a.as_raw()),
            "[J" => self.env.new_long_array(size).map(|a| a.as_raw()),
            "[F" => self.env.new_float_array(size).map(|a| a.as_raw()),
            "[D" => self.env.new_double_array(size).map(|a| a.as_raw()),
            other if other.starts_with('[') => {
                let elem = &other[1..];
                let class = if elem.len() == 1 {
                    self.class_of(&format!("[{elem}"))?
                } else {
                    self.class_of(elem)?
                };
                self.env
                    .new_object_array(size, &class, JObject::null())
                    .map(|a| a.as_raw())
            }
            _ => return Err(VmError::Host(format!("new-array type {desc}"))),
        }
        .map_err(|e| VmError::Host(e.to_string()))?;
        self.check_exception()?;
        Ok(self.push_local(raw))
    }

    fn array_length(&mut self, array: u64) -> Result<i32> {
        let obj = self.obj(array)?;
        let len = self
            .env
            .get_array_length(&jni::objects::JPrimitiveArray::<jni::sys::jint>::from(obj))
            .or_else(|_| {
                let obj = self.obj(array)?;
                self.env
                    .get_array_length(&jni::objects::JObjectArray::from(obj))
                    .map_err(|e| VmError::Host(e.to_string()))
            })?;
        self.check_exception()?;
        Ok(len)
    }

    fn aget(&mut self, array: u64, index: i32, kind: ArrayKind) -> Result<u64> {
        let obj = self.obj(array)?;
        let len = self.array_length(array)?;
        if index < 0 || index >= len {
            return Err(VmError::ArrayIndex { index, length: len });
        }
        let value = if matches!(kind, ArrayKind::Object) {
            let arr = jni::objects::JObjectArray::from(obj);
            let elem = self
                .env
                .get_object_array_element(&arr, index)
                .map_err(|e| VmError::Host(e.to_string()))?;
            self.push_local(elem.as_raw())
        } else {
            let elem = self.elem_of(&obj, Elem::read_by(kind))?;
            read_element(self.env, obj, index, elem)?
        };
        self.check_exception()?;
        Ok(value)
    }

    fn aput(&mut self, array: u64, index: i32, kind: ArrayKind, value: u64) -> Result<()> {
        let len = self.array_length(array)?;
        if index < 0 || index >= len {
            return Err(VmError::ArrayIndex { index, length: len });
        }
        let obj = self.obj(array)?;
        if matches!(kind, ArrayKind::Object) {
            let arr = jni::objects::JObjectArray::from(obj);
            let elem = self.export_object(value);
            self.env
                .set_object_array_element(&arr, index, elem)
                .map_err(|e| VmError::Host(e.to_string()))?;
        } else {
            let elem = self.elem_of(&obj, Elem::read_by(kind))?;
            write_element(self.env, obj, index, elem, value)?;
        }
        self.check_exception()
    }

    fn fill_array(&mut self, array: u64, width: u16, data: &[u8]) -> Result<()> {
        // The payload only says how wide an element is: two bytes fill a `short[]` or a
        // `char[]`, four an `int[]` or a `float[]`.
        let candidates: &[Elem] = match width {
            1 => &[Elem::Byte, Elem::Boolean],
            2 => &[Elem::Short, Elem::Char],
            4 => &[Elem::Int, Elem::Float],
            8 => &[Elem::Long, Elem::Double],
            _ => return Err(VmError::Host("bad fill-array width".into())),
        };
        let width = usize::from(width);
        let len = self.array_length(array)?;
        let count = data.len() / width;
        if count > len as usize {
            return Err(VmError::ArrayIndex {
                index: len,
                length: len,
            });
        }
        let elem = self.elem_of(&self.obj(array)?, candidates)?;
        for (i, chunk) in data.chunks_exact(width).enumerate() {
            let mut bytes = [0u8; 8];
            bytes[..width].copy_from_slice(chunk);
            let value = u64::from_le_bytes(bytes);
            write_element(self.env, self.obj(array)?, i as i32, elem, value)?;
        }
        self.check_exception()
    }

    fn iget(&mut self, obj: u64, field: &FieldRef, kind: FieldKind) -> Result<u64> {
        let recv = self.obj(obj)?;
        let sig = Self::field_sig(kind, &field.ty);
        let value = match self.env.get_field(&recv, &field.name, &sig) {
            Ok(value) => value,
            Err(e) => return Err(self.raised(e)),
        };
        self.check_exception()?;
        jvalue_bits(self, value, kind)
    }

    fn iput(&mut self, obj: u64, field: &FieldRef, kind: FieldKind, value: u64) -> Result<()> {
        let recv = self.obj(obj)?;
        let sig = Self::field_sig(kind, &field.ty);
        let keep = self.export_object(if matches!(kind, FieldKind::Object) {
            value
        } else {
            0
        });
        let jv = bits_jvalue(kind, value, &keep);
        match self.env.set_field(&recv, &field.name, &sig, jv) {
            Ok(value) => value,
            Err(e) => return Err(self.raised(e)),
        };
        self.check_exception()
    }

    fn sget(&mut self, field: &FieldRef, kind: FieldKind) -> Result<u64> {
        let class = self.class_of(&field.class)?;
        let sig = Self::field_sig(kind, &field.ty);
        let value = match self.env.get_static_field(&class, &field.name, &sig) {
            Ok(value) => value,
            Err(e) => return Err(self.raised(e)),
        };
        self.check_exception()?;
        jvalue_bits(self, value, kind)
    }

    fn sput(&mut self, field: &FieldRef, kind: FieldKind, value: u64) -> Result<()> {
        let class = self.class_of(&field.class)?;
        let sig = Self::field_sig(kind, &field.ty);
        let keep = self.export_object(if matches!(kind, FieldKind::Object) {
            value
        } else {
            0
        });
        let jv = bits_jvalue(kind, value, &keep);
        let fid = match self.env.get_static_field_id(&class, &field.name, &sig) {
            Ok(value) => value,
            Err(e) => return Err(self.raised(e)),
        };
        match self.env.set_static_field(&class, fid, jv) {
            Ok(value) => value,
            Err(e) => return Err(self.raised(e)),
        };
        self.check_exception()
    }

    fn invoke(&mut self, kind: InvokeKind, method: &MethodRef, args: &[u64]) -> Result<HostValue> {
        let mut keep: Vec<JObject> = Vec::new();
        let mut cursor = 0usize;
        let recv = if matches!(kind, InvokeKind::Static) {
            None
        } else {
            let handle = *args.first().ok_or(VmError::NullPointer)?;
            cursor = 1;
            Some(self.obj(handle)?)
        };
        for prim in &method.args {
            let bits = *args.get(cursor).unwrap_or(&0);
            cursor += 1;
            if *prim == Prim::Object {
                keep.push(self.export_object(bits));
            } else {
                keep.push(JObject::null());
            }
        }
        let start = usize::from(!matches!(kind, InvokeKind::Static));
        let arg_bits: Vec<u64> = method
            .args
            .iter()
            .enumerate()
            .map(|(i, _)| *args.get(start + i).unwrap_or(&0))
            .collect();
        let jargs: Vec<JValue> = method
            .args
            .iter()
            .zip(arg_bits.iter())
            .zip(keep.iter())
            .map(|((prim, bits), obj)| prim_jvalue(*prim, *bits, obj))
            .collect();
        let class = self.class_of(&method.class)?;
        let ret = return_type(method.ret);
        let owned = if matches!(kind, InvokeKind::Static) {
            let mid = match self
                .env
                .get_static_method_id(&class, &method.name, &method.sig)
            {
                Ok(value) => value,
                Err(e) => return Err(self.raised(e)),
            };
            let raw_args = jvalues(&jargs);
            let called = unsafe {
                self.env
                    .call_static_method_unchecked(&class, mid, ret, &raw_args)
            };
            match called {
                Ok(value) => value,
                Err(e) => return Err(self.raised(e)),
            }
        } else if matches!(kind, InvokeKind::Direct | InvokeKind::Super) {
            let recv = recv.ok_or(VmError::NullPointer)?;
            let called = call_nonvirtual(
                self.env,
                &recv,
                &class,
                &method.name,
                &method.sig,
                ret,
                &jargs,
            );
            match called {
                Ok(value) => value,
                Err(e) => return Err(self.raised(e)),
            }
        } else {
            let recv = recv.ok_or(VmError::NullPointer)?;
            match self
                .env
                .call_method(&recv, &method.name, &method.sig, &jargs)
            {
                Ok(value) => value,
                Err(e) => return Err(self.raised(e)),
            }
        };
        self.check_exception()?;
        Ok(owned_bits(self, owned, method.ret))
    }

    fn check_cast(&mut self, obj: u64, desc: &str) -> Result<()> {
        if !self.instance_of(obj, desc)? {
            return Err(VmError::ClassCast(desc.to_string()));
        }
        Ok(())
    }

    fn instance_of(&mut self, obj: u64, desc: &str) -> Result<bool> {
        if obj == 0 {
            return Ok(false);
        }
        let recv = self.obj(obj)?;
        let class = self.class_of(desc)?;
        let yes = self
            .env
            .is_instance_of(&recv, &class)
            .map_err(|e| VmError::Host(e.to_string()))?;
        self.check_exception()?;
        Ok(yes)
    }

    fn throw_object(&mut self, obj: u64) -> Result<()> {
        let thrown = self.obj(obj)?;
        self.pending = Some(thrown.as_raw());
        Err(VmError::Thrown)
    }

    fn monitor_enter(&mut self, obj: u64) -> Result<()> {
        let recv = self.obj(obj)?;
        unsafe {
            monitor(self.env, recv.as_raw(), true)?;
        }
        self.check_exception()
    }

    fn monitor_exit(&mut self, obj: u64) -> Result<()> {
        let recv = self.obj(obj)?;
        unsafe {
            monitor(self.env, recv.as_raw(), false)?;
        }
        self.check_exception()
    }

    fn exception_for(&mut self, err: &VmError) -> Result<u64> {
        // A JNI call that fails because a class, method or field does not exist at run time
        // returns its error with the Java exception still pending. Adopt it as the exception
        // of the virtualized method: any other JNI call made while it is pending, such as
        // the `throw_new` below, aborts the process.
        if self.pending.is_none() {
            let _ = self.check_exception();
        }
        if let Some(pending) = self.pending {
            return self.import_object(&unsafe { JObject::from_raw(pending) });
        }
        let (class, msg) = match err {
            VmError::DivByZero => ("java/lang/ArithmeticException", "/ by zero"),
            VmError::NullPointer => ("java/lang/NullPointerException", "takya-vm"),
            VmError::ArrayIndex { .. } => ("java/lang/ArrayIndexOutOfBoundsException", "takya-vm"),
            VmError::NegativeArraySize(_) => ("java/lang/NegativeArraySizeException", "takya-vm"),
            VmError::ClassCast(_) => ("java/lang/ClassCastException", "takya-vm"),
            VmError::Thrown => ("java/lang/RuntimeException", "takya-vm"),
            _ => ("java/lang/IllegalStateException", "takya-vm"),
        };
        self.env
            .throw_new(class, msg)
            .map_err(|e| VmError::Host(e.to_string()))?;
        let thrown = self
            .env
            .exception_occurred()
            .map_err(|e| VmError::Host(e.to_string()))?;
        let _ = self.env.exception_clear();
        let handle = self.import_object(&thrown)?;
        self.pending = Some(self.export_object(handle).as_raw());
        Ok(handle)
    }

    fn is_instance(&mut self, obj: u64, desc: &str) -> Result<bool> {
        self.instance_of(obj, desc)
    }

    fn release(&mut self, handle: u64) {
        if handle == 0 {
            return;
        }
        if let Some(raw) = self.locals.get((handle - 1) as usize).copied() {
            let obj = unsafe { JObject::from_raw(raw) };
            let _ = self.env.delete_local_ref(obj);
        }
    }
}

fn jni_class_name(desc: &str) -> String {
    if desc.starts_with('[') {
        desc.to_string()
    } else if let Some(inner) = desc.strip_prefix('L').and_then(|s| s.strip_suffix(';')) {
        inner.to_string()
    } else {
        desc.to_string()
    }
}

fn return_type(ret: Prim) -> jni::signature::ReturnType {
    use jni::signature::{Primitive, ReturnType};
    match ret {
        Prim::Void => ReturnType::Primitive(Primitive::Void),
        Prim::Boolean => ReturnType::Primitive(Primitive::Boolean),
        Prim::Byte => ReturnType::Primitive(Primitive::Byte),
        Prim::Short => ReturnType::Primitive(Primitive::Short),
        Prim::Char => ReturnType::Primitive(Primitive::Char),
        Prim::Int => ReturnType::Primitive(Primitive::Int),
        Prim::Long => ReturnType::Primitive(Primitive::Long),
        Prim::Float => ReturnType::Primitive(Primitive::Float),
        Prim::Double => ReturnType::Primitive(Primitive::Double),
        Prim::Object => ReturnType::Object,
    }
}

fn prim_jvalue<'local>(
    prim: Prim,
    bits: u64,
    obj: &'local JObject<'local>,
) -> JValue<'local, 'local> {
    match prim {
        Prim::Boolean => JValue::Bool(u8::from(bits != 0)),
        Prim::Byte => JValue::Byte(bits as i8),
        Prim::Short => JValue::Short(bits as i16),
        Prim::Char => JValue::Char(bits as u16),
        Prim::Int => JValue::Int(bits as i32),
        Prim::Float => JValue::Float(f32::from_bits(bits as u32)),
        Prim::Long => JValue::Long(bits as i64),
        Prim::Double => JValue::Double(f64::from_bits(bits)),
        Prim::Object => JValue::Object(obj),
        Prim::Void => JValue::Void,
    }
}

fn bits_jvalue<'local>(
    kind: FieldKind,
    value: u64,
    keep: &'local JObject<'local>,
) -> JValue<'local, 'local> {
    match kind {
        FieldKind::Boolean => JValue::Bool(u8::from(value != 0)),
        FieldKind::Byte => JValue::Byte(value as i8),
        FieldKind::Char => JValue::Char(value as u16),
        FieldKind::Short => JValue::Short(value as i16),
        FieldKind::Wide => JValue::Long(value as i64),
        FieldKind::Object => JValue::Object(keep),
        FieldKind::Int => JValue::Int(value as i32),
    }
}

fn jvalue_bits(
    host: &mut JniHost<'_, '_>,
    value: jni::objects::JValueOwned,
    kind: FieldKind,
) -> Result<u64> {
    Ok(match kind {
        FieldKind::Object => {
            let obj = value.l().map_err(|e| VmError::Host(e.to_string()))?;
            host.push_local(obj.as_raw())
        }
        FieldKind::Wide => value.j().unwrap_or(0) as u64,
        FieldKind::Boolean => u64::from(value.z().unwrap_or(false)),
        FieldKind::Byte => value.b().unwrap_or(0) as u8 as u64,
        FieldKind::Char => u64::from(value.c().unwrap_or(0)),
        FieldKind::Short => value.s().unwrap_or(0) as u16 as u64,
        FieldKind::Int => value.i().unwrap_or(0) as u32 as u64,
    })
}

fn owned_bits(
    host: &mut JniHost<'_, '_>,
    value: jni::objects::JValueOwned,
    ret: Prim,
) -> HostValue {
    let bits = match ret {
        Prim::Void => 0,
        Prim::Object => {
            let obj = value.l().unwrap_or(JObject::null());
            host.push_local(obj.as_raw())
        }
        Prim::Long => value.j().unwrap_or(0) as u64,
        Prim::Double => value.d().unwrap_or(0.0).to_bits(),
        Prim::Float => value.f().unwrap_or(0.0).to_bits() as u64,
        // Each narrow type has its own variant: reading a `boolean` result as an int fails,
        // and the fallback made every such call return 0.
        Prim::Boolean => u64::from(value.z().unwrap_or(false)),
        Prim::Byte => value.b().unwrap_or(0) as u8 as u64,
        Prim::Short => value.s().unwrap_or(0) as u16 as u64,
        Prim::Char => u64::from(value.c().unwrap_or(0)),
        Prim::Int => value.i().unwrap_or(0) as u32 as u64,
    };
    HostValue { kind: ret, bits }
}

fn jvalues(args: &[JValue]) -> Vec<jvalue> {
    args.iter().map(|v| v.as_jni()).collect()
}

/// The element type of a primitive array.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Elem {
    Boolean,
    Byte,
    Char,
    Short,
    Int,
    Float,
    Long,
    Double,
}

impl Elem {
    fn array_desc(self) -> &'static str {
        match self {
            Self::Boolean => "[Z",
            Self::Byte => "[B",
            Self::Char => "[C",
            Self::Short => "[S",
            Self::Int => "[I",
            Self::Float => "[F",
            Self::Long => "[J",
            Self::Double => "[D",
        }
    }

    /// The element types an array instruction of this kind may meet. The verifier lets
    /// `aget` and `aput` work on a `float[]` and the wide forms on a `double[]`; the narrow
    /// forms are exact, and `byte` and `boolean` stand in for each other only as a guard.
    fn read_by(kind: ArrayKind) -> &'static [Elem] {
        match kind {
            ArrayKind::Boolean => &[Elem::Boolean, Elem::Byte],
            ArrayKind::Byte => &[Elem::Byte, Elem::Boolean],
            ArrayKind::Char => &[Elem::Char],
            ArrayKind::Short => &[Elem::Short],
            ArrayKind::Int => &[Elem::Int, Elem::Float],
            ArrayKind::Wide => &[Elem::Long, Elem::Double],
            ArrayKind::Object => &[],
        }
    }
}

/// One element, as the bits of its type: the interpreter widens them.
fn read_element(env: &mut JNIEnv, obj: JObject, index: i32, elem: Elem) -> Result<u64> {
    use jni::objects as o;
    let host = |e: jni::errors::Error| VmError::Host(e.to_string());
    Ok(match elem {
        Elem::Boolean => {
            let mut buf = [0u8; 1];
            env.get_boolean_array_region(o::JBooleanArray::from(obj), index, &mut buf)
                .map_err(host)?;
            u64::from(buf[0] != 0)
        }
        Elem::Byte => {
            let mut buf = [0i8; 1];
            env.get_byte_array_region(o::JByteArray::from(obj), index, &mut buf)
                .map_err(host)?;
            buf[0] as u8 as u64
        }
        Elem::Char => {
            let mut buf = [0u16; 1];
            env.get_char_array_region(o::JCharArray::from(obj), index, &mut buf)
                .map_err(host)?;
            u64::from(buf[0])
        }
        Elem::Short => {
            let mut buf = [0i16; 1];
            env.get_short_array_region(o::JShortArray::from(obj), index, &mut buf)
                .map_err(host)?;
            buf[0] as u16 as u64
        }
        Elem::Int => {
            let mut buf = [0i32; 1];
            env.get_int_array_region(o::JIntArray::from(obj), index, &mut buf)
                .map_err(host)?;
            buf[0] as u32 as u64
        }
        Elem::Float => {
            let mut buf = [0f32; 1];
            env.get_float_array_region(o::JFloatArray::from(obj), index, &mut buf)
                .map_err(host)?;
            u64::from(buf[0].to_bits())
        }
        Elem::Long => {
            let mut buf = [0i64; 1];
            env.get_long_array_region(o::JLongArray::from(obj), index, &mut buf)
                .map_err(host)?;
            buf[0] as u64
        }
        Elem::Double => {
            let mut buf = [0f64; 1];
            env.get_double_array_region(o::JDoubleArray::from(obj), index, &mut buf)
                .map_err(host)?;
            buf[0].to_bits()
        }
    })
}

fn write_element(env: &mut JNIEnv, obj: JObject, index: i32, elem: Elem, value: u64) -> Result<()> {
    use jni::objects as o;
    match elem {
        Elem::Boolean => env.set_boolean_array_region(
            o::JBooleanArray::from(obj),
            index,
            &[u8::from(value & 0xff != 0)],
        ),
        Elem::Byte => env.set_byte_array_region(o::JByteArray::from(obj), index, &[value as i8]),
        Elem::Char => env.set_char_array_region(o::JCharArray::from(obj), index, &[value as u16]),
        Elem::Short => {
            env.set_short_array_region(o::JShortArray::from(obj), index, &[value as i16])
        }
        Elem::Int => env.set_int_array_region(o::JIntArray::from(obj), index, &[value as i32]),
        Elem::Float => env.set_float_array_region(
            o::JFloatArray::from(obj),
            index,
            &[f32::from_bits(value as u32)],
        ),
        Elem::Long => env.set_long_array_region(o::JLongArray::from(obj), index, &[value as i64]),
        Elem::Double => {
            env.set_double_array_region(o::JDoubleArray::from(obj), index, &[f64::from_bits(value)])
        }
    }
    .map_err(|e| VmError::Host(e.to_string()))
}

fn call_nonvirtual(
    env: &mut JNIEnv,
    recv: &JObject,
    class: &JClass,
    name: &str,
    sig: &str,
    ret: jni::signature::ReturnType,
    args: &[JValue],
) -> Result<jni::objects::JValueOwned<'static>> {
    let mid = env
        .get_method_id(class, name, sig)
        .map_err(|e| VmError::Host(e.to_string()))?;
    let raw_args = jvalues(args);
    let ptr = env.get_native_interface();
    let owned = unsafe {
        let iface = *ptr;
        match ret {
            jni::signature::ReturnType::Primitive(jni::signature::Primitive::Void) => {
                ((*iface).CallNonvirtualVoidMethodA).unwrap()(
                    ptr,
                    recv.as_raw(),
                    class.as_raw(),
                    mid.into_raw(),
                    raw_args.as_ptr(),
                );
                jni::objects::JValueOwned::Void
            }
            jni::signature::ReturnType::Object | jni::signature::ReturnType::Array => {
                let obj = ((*iface).CallNonvirtualObjectMethodA).unwrap()(
                    ptr,
                    recv.as_raw(),
                    class.as_raw(),
                    mid.into_raw(),
                    raw_args.as_ptr(),
                );
                jni::objects::JValueOwned::Object(JObject::from_raw(obj))
            }
            jni::signature::ReturnType::Primitive(jni::signature::Primitive::Long) => {
                let v = ((*iface).CallNonvirtualLongMethodA).unwrap()(
                    ptr,
                    recv.as_raw(),
                    class.as_raw(),
                    mid.into_raw(),
                    raw_args.as_ptr(),
                );
                jni::objects::JValueOwned::Long(v)
            }
            jni::signature::ReturnType::Primitive(jni::signature::Primitive::Double) => {
                let v = ((*iface).CallNonvirtualDoubleMethodA).unwrap()(
                    ptr,
                    recv.as_raw(),
                    class.as_raw(),
                    mid.into_raw(),
                    raw_args.as_ptr(),
                );
                jni::objects::JValueOwned::Double(v)
            }
            jni::signature::ReturnType::Primitive(jni::signature::Primitive::Float) => {
                let v = ((*iface).CallNonvirtualFloatMethodA).unwrap()(
                    ptr,
                    recv.as_raw(),
                    class.as_raw(),
                    mid.into_raw(),
                    raw_args.as_ptr(),
                );
                jni::objects::JValueOwned::Float(v)
            }
            // The JNI function has to match the declared return type: the int variant on a
            // `boolean` method is an error that CheckJNI aborts on.
            jni::signature::ReturnType::Primitive(jni::signature::Primitive::Boolean) => {
                let v = ((*iface).CallNonvirtualBooleanMethodA).unwrap()(
                    ptr,
                    recv.as_raw(),
                    class.as_raw(),
                    mid.into_raw(),
                    raw_args.as_ptr(),
                );
                jni::objects::JValueOwned::Bool(v)
            }
            jni::signature::ReturnType::Primitive(jni::signature::Primitive::Byte) => {
                let v = ((*iface).CallNonvirtualByteMethodA).unwrap()(
                    ptr,
                    recv.as_raw(),
                    class.as_raw(),
                    mid.into_raw(),
                    raw_args.as_ptr(),
                );
                jni::objects::JValueOwned::Byte(v)
            }
            jni::signature::ReturnType::Primitive(jni::signature::Primitive::Char) => {
                let v = ((*iface).CallNonvirtualCharMethodA).unwrap()(
                    ptr,
                    recv.as_raw(),
                    class.as_raw(),
                    mid.into_raw(),
                    raw_args.as_ptr(),
                );
                jni::objects::JValueOwned::Char(v)
            }
            jni::signature::ReturnType::Primitive(jni::signature::Primitive::Short) => {
                let v = ((*iface).CallNonvirtualShortMethodA).unwrap()(
                    ptr,
                    recv.as_raw(),
                    class.as_raw(),
                    mid.into_raw(),
                    raw_args.as_ptr(),
                );
                jni::objects::JValueOwned::Short(v)
            }
            jni::signature::ReturnType::Primitive(jni::signature::Primitive::Int) => {
                let v = ((*iface).CallNonvirtualIntMethodA).unwrap()(
                    ptr,
                    recv.as_raw(),
                    class.as_raw(),
                    mid.into_raw(),
                    raw_args.as_ptr(),
                );
                jni::objects::JValueOwned::Int(v)
            }
        }
    };
    // Lifetime is tied to the current JNI frame; transmute to the owned return used by invoke.
    Ok(unsafe {
        std::mem::transmute::<jni::objects::JValueOwned<'_>, jni::objects::JValueOwned<'static>>(
            owned,
        )
    })
}

unsafe fn monitor(env: &JNIEnv, obj: jobject, enter: bool) -> Result<()> {
    let ptr = env.get_native_interface();
    let iface = unsafe { *ptr };
    let rc = if enter {
        unsafe { ((*iface).MonitorEnter).unwrap()(ptr, obj) }
    } else {
        unsafe { ((*iface).MonitorExit).unwrap()(ptr, obj) }
    };
    if rc != 0 {
        Err(VmError::Host("monitor failed".into()))
    } else {
        Ok(())
    }
}
