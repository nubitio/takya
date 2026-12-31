package io.nubit.takya.runtime;

import java.util.ArrayList;
import java.util.List;

/** Host JVM check of on-screen malware heuristics. */
public final class TakyaScreenSignalsCheck {
    public static void main(String[] args) {
        require(TakyaScreenSignals.touchObscured(0x1), "obscured flag");
        require(TakyaScreenSignals.touchPartiallyObscured(0x2), "partial flag");
        require(TakyaScreenSignals.overlayBitsFromFlags(0) == 0, "clean touch");
        require(
                TakyaScreenSignals.overlayBitsFromFlags(0x3)
                        == (TakyaScreenSignals.OVERLAY_OBSCURED | TakyaScreenSignals.OVERLAY_PARTIAL),
                "combined overlay bits");

        require(
                TakyaScreenSignals.packageAllowlisted("com.google.android.marvin.talkback", null),
                "talkback is allowlisted");
        require(
                TakyaScreenSignals.packageAllowlisted(
                        "com.example.reader", new String[] {"com.example.reader"}),
                "extra allowlist");
        require(
                !TakyaScreenSignals.packageAllowlisted("com.evil.overlay", null),
                "unknown a11y package is not allowlisted");
        String[] pkgs =
                TakyaScreenSignals.packagesFromEnabledServices(
                        "com.google.android.marvin.talkback/.TalkBackService:com.evil.spy/.Svc");
        require(pkgs.length == 2, "parsed two accessibility packages");
        require("com.evil.spy".equals(pkgs[1]), "second package");

        require(
                !TakyaScreenSignals.dataDirLooksCloned(
                        "/data/user/0/io.nubit.sample", "io.nubit.sample", 10123),
                "normal data dir");
        require(
                TakyaScreenSignals.dataDirLooksCloned(
                        "/data/user/0/com.lbe.parallel/io.nubit.sample", "io.nubit.sample", 10123),
                "parallel data dir");
        require(
                TakyaScreenSignals.dataDirLooksCloned(
                        "/data/user/999/io.nubit.sample", "io.nubit.sample", 99910123),
                "user 999 virtual space");
        require(TakyaScreenSignals.userIdFromUid(1010123) == 10, "work profile user id");
        require(
                "libva".equals(
                        TakyaScreenSignals.firstCloneMapMarker(
                                "7f00 r-xp 0 00:00 0 /data/data/io.va.exposed/lib/libva.so\n")),
                "clone maps marker");

        require(TakyaScreenSignals.vpnInterfaceName("tun0"), "tun iface");
        require(!TakyaScreenSignals.vpnInterfaceName("wlan0"), "wifi is not vpn");
        require(
                TakyaScreenSignals.displayLooksCaptured(1, 0, 8, "virtual-display"),
                "presentation display");
        require(!TakyaScreenSignals.displayLooksCaptured(0, 0, 0, "Built-in Screen"), "default display");

        List<String> findings = new ArrayList<String>();
        TakyaScreenSignals.appendOverlayFindings(
                TakyaScreenSignals.OVERLAY_OBSCURED, "touch:obscured", findings);
        TakyaScreenSignals.appendAccessibilityFindings(
                TakyaScreenSignals.A11Y_UNTRUSTED, "a11y:com.evil.spy", findings);
        TakyaScreenSignals.appendScreenCaptureFindings(
                TakyaScreenSignals.CAPTURE_CALLBACK, "callback:screen_captured", findings);
        TakyaScreenSignals.appendCloneFindings(
                TakyaScreenSignals.CLONE_DATADIR, "datadir:/data/user/999/app", findings);
        TakyaScreenSignals.appendDeveloperFindings(
                TakyaScreenSignals.DEV_ADB, "adb_enabled", findings);
        TakyaScreenSignals.appendVpnFindings(TakyaScreenSignals.VPN_TRANSPORT, "transport_vpn", findings);
        require(findings.size() == 6, "six structured findings");
        require(findings.get(0).startsWith("OVERLAY_DETECTED"), findings.get(0));
        require(findings.get(1).startsWith("ACCESSIBILITY_DETECTED"), findings.get(1));
        require(findings.get(2).startsWith("SCREEN_CAPTURE_DETECTED"), findings.get(2));
        require(findings.get(3).startsWith("APP_CLONE_DETECTED"), findings.get(3));
        require(findings.get(4).startsWith("DEVELOPER_OPTIONS_DETECTED"), findings.get(4));
        require(findings.get(5).startsWith("VPN_DETECTED"), findings.get(5));

        System.out.println("TakyaScreenSignalsCheck OK");
    }

    private static void require(boolean condition, String what) {
        if (!condition) {
            throw new AssertionError(what);
        }
    }
}
