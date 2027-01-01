package io.nubit.takya.runtime;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Host-testable scoring helpers for hidden-root findings. Free of Android APIs.
 */
final class TakyaRootHidingSignals {
    static final int HIDE_MOUNT_NS = 1;
    static final int HIDE_OVERLAY = 1 << 1;
    static final int HIDE_ZYGISK = 1 << 2;
    static final int HIDE_MAPS = 1 << 3;
    static final int HIDE_PROPS = 1 << 4;
    static final int HIDE_SU_SYSCALL = 1 << 5;
    static final int HIDE_PACKAGES = 1 << 6;
    static final int DEFAULT_THRESHOLD = 40;

    static final String[] ROOT_MANAGER_PACKAGES = {
        "com.topjohnwu.magisk",
        "io.github.huskydg.magisk",
        "io.github.vvb2060.magisk",
        "me.weishu.kernelsu",
        "com.rifsxd.ksunext",
        "me.bmax.apatch",
        "eu.chainfire.supersu",
        "com.noshufou.android.su",
        "com.koushikdutta.superuser",
        "com.thirdparty.superuser",
        "com.yellowes.su",
        "com.kingroot.kinguser",
        "com.kingo.root",
        "com.zhiqupk.root.global",
        "com.alephzain.framaroot",
        "com.devadvance.rootcloak",
        "com.devadvance.rootcloakplus",
        "de.robv.android.xposed.installer",
        "org.meowcat.edxposed.manager",
        "org.lsposed.manager",
        "io.github.lsposed.manager",
        "com.solohsu.android.edxp.manager",
        "com.formyhm.hideroot",
        "com.amphoras.hidemyroot"
    };

    private TakyaRootHidingSignals() {}

    static int thresholdOrDefault(int pinned) {
        return pinned <= 0 ? DEFAULT_THRESHOLD : pinned;
    }

    static boolean detected(int score, int bits, int threshold) {
        return bits != 0 && score >= thresholdOrDefault(threshold);
    }

    static boolean packageLooksLikeRootManager(String packageName) {
        if (packageName == null || packageName.isEmpty()) {
            return false;
        }
        String lower = packageName.toLowerCase(Locale.US);
        for (int i = 0; i < ROOT_MANAGER_PACKAGES.length; i++) {
            if (lower.equals(ROOT_MANAGER_PACKAGES[i])) {
                return true;
            }
        }
        return lower.contains("magisk") || lower.contains("kernelsu") || lower.contains("apatch");
    }

    static void appendFindings(int bits, int score, String detail, List<String> findings) {
        if (bits == 0 && score == 0) {
            return;
        }
        StringBuilder sb = new StringBuilder("ROOT_HIDING_DETECTED");
        sb.append(" bits=0x").append(Integer.toHexString(bits));
        sb.append(" score=").append(score);
        String labels = labels(bits);
        if (!labels.isEmpty()) {
            sb.append(" signals=").append(labels);
        }
        if (detail != null && !detail.isEmpty()) {
            sb.append(" detail=").append(detail);
        }
        findings.add(sb.toString());
    }

    private static String labels(int bits) {
        List<String> labels = new ArrayList<String>();
        if ((bits & HIDE_MOUNT_NS) != 0) {
            labels.add("mount_ns");
        }
        if ((bits & HIDE_OVERLAY) != 0) {
            labels.add("overlay");
        }
        if ((bits & HIDE_ZYGISK) != 0) {
            labels.add("zygisk");
        }
        if ((bits & HIDE_MAPS) != 0) {
            labels.add("maps");
        }
        if ((bits & HIDE_PROPS) != 0) {
            labels.add("props");
        }
        if ((bits & HIDE_SU_SYSCALL) != 0) {
            labels.add("su_syscall");
        }
        if ((bits & HIDE_PACKAGES) != 0) {
            labels.add("packages");
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < labels.size(); i++) {
            if (i > 0) {
                sb.append('|');
            }
            sb.append(labels.get(i));
        }
        return sb.toString();
    }
}
