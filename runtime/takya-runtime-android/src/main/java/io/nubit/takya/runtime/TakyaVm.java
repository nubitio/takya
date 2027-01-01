package io.nubit.takya.runtime;

/**
 * DEX-side entry for virtualized methods. Stubs pack primitive arguments into
 * a {@code long[]} and call one of {@code exec*}. The interpreter lives in
 * {@code libtakya_runtime_jni.so}.
 */
public final class TakyaVm {
    private static boolean ready;

    private TakyaVm() {}

    public static synchronized void ensureReady() {
        if (ready) {
            return;
        }
        byte[] blobs = TakyaVmVault.BLOBS;
        byte[] key = TakyaVmVault.KEY;
        byte[] isa = TakyaVmVault.ISA;
        byte[] bind = TakyaVmVault.BIND;
        if (blobs == null || isa == null) {
            throw new IllegalStateException("Takya VM vault is missing");
        }
        TakyaNativeBridge.vmInit(
                blobs,
                key == null ? new byte[0] : key,
                isa,
                bind == null ? new byte[0] : bind,
                TakyaVmVault.MODE);
        ready = true;
    }

    public static int execI(int id, long[] args) {
        ensureReady();
        return TakyaNativeBridge.vmExecI(id, args);
    }

    public static long execJ(int id, long[] args) {
        ensureReady();
        return TakyaNativeBridge.vmExecJ(id, args);
    }

    public static float execF(int id, long[] args) {
        ensureReady();
        return TakyaNativeBridge.vmExecF(id, args);
    }

    public static double execD(int id, long[] args) {
        ensureReady();
        return TakyaNativeBridge.vmExecD(id, args);
    }

    public static void execV2(int id, long[] prims, Object[] objs) {
        ensureReady();
        TakyaNativeBridge.vmExecV2(id, prims, objs);
    }

    public static int execI2(int id, long[] prims, Object[] objs) {
        ensureReady();
        return TakyaNativeBridge.vmExecI2(id, prims, objs);
    }

    public static long execJ2(int id, long[] prims, Object[] objs) {
        ensureReady();
        return TakyaNativeBridge.vmExecJ2(id, prims, objs);
    }

    public static float execF2(int id, long[] prims, Object[] objs) {
        ensureReady();
        return TakyaNativeBridge.vmExecF2(id, prims, objs);
    }

    public static double execD2(int id, long[] prims, Object[] objs) {
        ensureReady();
        return TakyaNativeBridge.vmExecD2(id, prims, objs);
    }

    public static Object execO2(int id, long[] prims, Object[] objs) {
        ensureReady();
        return TakyaNativeBridge.vmExecO2(id, prims, objs);
    }
}
