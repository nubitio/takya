use takya_dex::CodeItem;
use takya_vm::{IsaKeys, VmError, VmVault, execute, execute_dalvik, translate_method, vm_key};

fn code(registers: u16, ins: u16, insns: Vec<u16>) -> CodeItem {
    CodeItem {
        registers_size: registers,
        ins_size: ins,
        outs_size: 0,
        debug_info: None,
        insns,
        tries: vec![],
        handlers: vec![],
    }
}

fn master() -> [u8; 32] {
    [0x5a; 32]
}

fn run_both(
    item: &CodeItem,
    shorty: &str,
    args: &[u64],
) -> (Result<u64, VmError>, Result<u64, VmError>) {
    let isa = IsaKeys::from_master(&master());
    let dex = takya_dex::build_stage1_ir();
    let blob = translate_method(1, &dex, item, shorty, true, &isa).expect("translate");
    let vault = VmVault {
        isa,
        encrypted: true,
        methods: vec![blob],
    };
    let key = vm_key(&master());
    let encoded = vault.encode(&key);
    let decoded = VmVault::decode(&encoded, &key).expect("decode");
    let vm = execute(&decoded, 1, args).map(|v| v.bits);
    let dalvik = execute_dalvik(item, shorty, args).map(|v| v.bits);
    (vm, dalvik)
}

fn assert_match(item: &CodeItem, shorty: &str, args: &[u64]) {
    let (vm, dalvik) = run_both(item, shorty, args);
    assert_eq!(vm, dalvik, "args={args:?} shorty={shorty}");
}

#[test]
fn add_int_matches_dalvik() {
    // add-int v0, v0, v1; return v0
    let item = code(2, 2, vec![0x0090, 0x0100, 0x000f]);
    for a in [-3, 0, 1, 7, i32::MAX, i32::MIN] {
        for b in [-1, 0, 2, i32::MAX] {
            assert_match(&item, "III", &[a as u32 as u64, b as u32 as u64]);
        }
    }
}

#[test]
fn overflow_shifts_and_div_match() {
    // shl-int v0, v0, v1; return v0
    let shl = code(2, 2, vec![0x0098, 0x0100, 0x000f]);
    assert_match(&shl, "III", &[1, 32]);
    assert_match(&shl, "III", &[0x4000_0000, 1]);

    // div-int v0, v0, v1
    let div = code(2, 2, vec![0x0093, 0x0100, 0x000f]);
    assert_match(
        &div,
        "III",
        &[i32::MIN as u32 as u64, (-1i32) as u32 as u64],
    );
    let (vm, dalvik) = run_both(&div, "III", &[1, 0]);
    assert_eq!(vm, Err(VmError::DivByZero));
    assert_eq!(dalvik, Err(VmError::DivByZero));

    // rem-long
    let rem = code(4, 4, vec![0x009f, 0x0200, 0x0010]);
    assert_match(&rem, "JJJ", &[i64::MIN as u64, (-1i64) as u64]);
}

#[test]
fn lit_and_branches_and_switch() {
    // add-int/lit8 v0, v0, #3; if-gez v0, +3; const/4 v0, #0; return v0
    let item = code(
        1,
        1,
        vec![
            0x00d8, 0x0300, // add-int/lit8 v0, v0, #3
            0x003b, 0x0003, // if-gez v0, +3
            0x0012, // const/4 v0, #0
            0x000f, // return v0
        ],
    );
    for v in [-10, -3, -2, 0, 5] {
        assert_match(&item, "II", &[v as u32 as u64]);
    }

    // packed-switch v0, +7; return v0; pad; payload
    // keys 0,1,2 -> targets
    let mut insns = vec![
        0x002b,
        0x0007,
        0x0000,        // packed-switch v0, +7
        0x0012,        // const/4 v0, 0  fallthrough overwritten below
        0x1300 | 0x11, // dummy
        0x000f,
        0x0000, // pad to even? payload at 7
    ];
    // Build a clean packed switch method:
    // pc0 packed-switch v1 +8
    // pc3 const/4 v0, 9; return v0     default
    // pc6 const/16 v0, 10; return
    // pc9 const/16 v0, 20; return
    // pc12 packed payload
    insns = vec![
        0x012b, 0x000c, 0x0000, // packed-switch v1, +12
        0x0013, 9, // const/16 v0, 9
        0x000f, 0x0013, 10, 0x000f, 0x0013, 20, 0x000f, 0x0100, 2, // packed, size 2
        0, 0, // first key 0
        6, 0, // target pc 6, relative 6-0=6
        9, 0, // target pc 9
    ];
    let packed = code(2, 2, insns);
    for key in [-1, 0, 1, 2, 3] {
        assert_match(&packed, "III", &[0, key as u32 as u64]);
    }
}

#[test]
fn sparse_switch_and_long_cmp() {
    // sparse-switch v1, +8
    // default: const/16 v0, 1; return
    // case 7 -> const/16 v0, 7
    // case 42 -> const/16 v0, 42
    let insns = vec![
        0x012c, 0x000c, 0x0000, 0x0013, 1, 0x000f, 0x0013, 7, 0x000f, 0x0013, 42, 0x000f, 0x0200,
        2, 7, 0, 42, 0, 6, 0, // target rel from switch pc 0 -> 6
        9, 0,
    ];
    let sparse = code(2, 2, insns);
    for key in [0, 7, 42, 8] {
        assert_match(&sparse, "III", &[0, key]);
    }

    // cmp-long v0, v2, v4; return v0   registers: v0 local, v1 unused?, ins 4 -> v?
    // static JJJ: ins=4, use registers 5: v0 result, params v1-v2 and v3-v4
    let cmp = code(5, 4, vec![0x0031, 0x0301, 0x000f]);
    assert_match(&cmp, "IJJ", &[5, 5]);
    assert_match(&cmp, "IJJ", &[9, 3]);
    assert_match(&cmp, "IJJ", &[1, 8]);
}

#[test]
fn float_double_nan_and_convert() {
    // cmpl-float v0, v1, v2; return v0
    let item = code(3, 2, vec![0x002d, 0x0201, 0x000f]);
    let nan = f32::NAN.to_bits() as u64;
    assert_match(&item, "IFF", &[nan, 1.0f32.to_bits() as u64]);
    assert_match(&item, "IFF", &[1.0f32.to_bits() as u64, nan]);

    // int-to-long v0, v2; return-wide v0   regs 3 ins 1? II wait shorty JI: return long, param int
    // registers 3, ins 1, param at v2
    let conv = code(3, 1, vec![0x2081, 0x0010]);
    assert_match(&conv, "JI", &[-7i32 as u32 as u64]);
}

#[test]
fn random_int_pipeline_matches() {
    // registers 4, ins 2, params v2 v3
    // move v0, v2; add-int v0, v0, v3; mul-int/lit8 v0, v0, #3
    // shl-int/lit8 v1, v2, #2; xor-int v0, v0, v1
    // if-gez v0, +3; neg-int v0, v0; return v0
    let body = code(
        4,
        2,
        vec![
            0x2001, // move v0, v2
            0x0090, 0x0300, // add-int v0, v0, v3
            0x00da, 0x0300, // mul-int/lit8 v0, v0, #3
            0x00e0, 0x0201, // shl-int/lit8 v1, v2, #2
            0x0097, 0x0100, // xor-int v0, v0, v1
            0x003b, 0x0003, // if-gez v0, +3
            0x007b, // neg-int v0, v0
            0x000f,
        ],
    );
    let mut seed = 0x1234_5678u32;
    for _ in 0..200 {
        seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
        let a = seed as i32;
        seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
        let b = seed as i32;
        assert_match(&body, "III", &[a as u32 as u64, b as u32 as u64]);
    }
}

#[test]
fn a_branch_after_a_two_address_operation_lands_on_its_target() {
    // int v = (a + b) * 3; v ^= a << 2; return v < 0 ? -v : v;
    let mix = code(
        4,
        2,
        vec![
            0x0090, 0x0302, // add-int v0, v2, v3
            0x00da, 0x0300, // mul-int/lit8 v0, v0, 3
            0x01e0, 0x0202, // shl-int/lit8 v1, v2, 2
            0x10b7, // xor-int/2addr v0, v1
            0x003b, 0x0003, // if-gez v0, +3
            0x007b, // neg-int v0, v0
            0x000f, // return v0
        ],
    );
    for a in [-9, -1, 0, 7, 1 << 20, i32::MAX, i32::MIN] {
        for b in [-5, 0, 3, i32::MAX] {
            assert_match(&mix, "III", &[a as u32 as u64, b as u32 as u64]);
        }
    }
}

#[test]
fn a_loop_with_a_two_address_operation_runs_to_its_end() {
    // int total = 0; for (int i = 0; i < n; i++) total += i; return total;
    let sum = code(
        3,
        1,
        vec![
            0x0012, // const/4 v0, 0
            0x0112, // const/4 v1, 0
            0x2135, 0x0006, // if-ge v1, v2, +6
            0x10b0, // add-int/2addr v0, v1
            0x01d8, 0x0101, // add-int/lit8 v1, v1, 1
            0xfb28, // goto -5
            0x000f, // return v0
        ],
    );
    for n in [0u64, 1, 2, 9, 100] {
        let (vm, dalvik) = run_both(&sum, "II", &[n]);
        assert_eq!(vm, dalvik, "n={n}");
        assert_eq!(vm.unwrap(), (0..n).sum::<u64>(), "n={n}");
    }
}

#[test]
fn rejects_invoke_polymorphic() {
    let isa = IsaKeys::from_master(&master());
    let dex = takya_dex::build_stage1_ir();
    // invoke-polymorphic is outside phase 2.
    let invoke = code(1, 0, vec![0x10fa, 0, 0, 0x000e]);
    let err = translate_method(1, &dex, &invoke, "V", true, &isa).unwrap_err();
    assert!(err.reason.contains("phase-2"));
}

#[test]
fn different_seeds_permute_opcodes() {
    let a = IsaKeys::from_master(&[1u8; 32]);
    let b = IsaKeys::from_master(&[2u8; 32]);
    assert_ne!(a.encode, b.encode);
}

#[test]
fn micro_benchmark_vm_vs_dalvik() {
    let body = code(
        4,
        2,
        vec![
            0x2001, 0x0090, 0x0300, 0x00da, 0x0300, 0x0097, 0x0200, 0x000f,
        ],
    );
    let isa = IsaKeys::from_master(&master());
    let dex = takya_dex::build_stage1_ir();
    let blob = translate_method(1, &dex, &body, "III", true, &isa).unwrap();
    let vault = VmVault {
        isa,
        encrypted: false,
        methods: vec![blob],
    };
    let iters = 20_000u32;
    let start = std::time::Instant::now();
    for i in 0..iters {
        let _ = execute_dalvik(&body, "III", &[i as u64, 3]).unwrap();
    }
    let dalvik_ns = start.elapsed().as_nanos() / u128::from(iters);
    let start = std::time::Instant::now();
    for i in 0..iters {
        let _ = execute(&vault, 1, &[i as u64, 3]).unwrap();
    }
    let vm_ns = start.elapsed().as_nanos() / u128::from(iters);
    eprintln!(
        "vm-overhead dalvik_ref={dalvik_ns}ns vm={vm_ns}ns ratio={:.1}",
        vm_ns as f64 / dalvik_ns.max(1) as f64
    );
    assert!(
        vm_ns < 5_000_000,
        "interpreter is unexpectedly slow: {vm_ns} ns"
    );
}
