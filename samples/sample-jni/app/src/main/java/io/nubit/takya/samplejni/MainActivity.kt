package io.nubit.takya.samplejni

import android.app.Activity
import android.os.Bundle
import android.util.Log
import android.widget.TextView
import io.nubit.takya.runtime.TakyaIntegrity
import io.nubit.takya.runtime.TakyaNativeBridge

/**
 * Minimal host that exercises [TakyaNativeBridge] native methods and
 * [TakyaIntegrity] against the embedded `takya-integrity.json` manifest.
 */
class MainActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val view = TextView(this)
        val nativeAvailable = TakyaNativeBridge.isAvailable()
        val tracerPid = TakyaNativeBridge.readTracerPid()
        val traced = TakyaNativeBridge.isBeingTraced()
        val maps = TakyaNativeBridge.detectSuspiciousMaps()
        val digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        val ctMatch = TakyaNativeBridge.constantTimeEqualsHex(digest, digest)
        val integrity =
            TakyaIntegrity.check(this) { result ->
                Log.i("TakyaJniSample", "callback $result")
            }
        val text =
            "nativeAvailable=$nativeAvailable tracerPid=$tracerPid traced=$traced " +
                "maps=$maps ctMatch=$ctMatch integrity=$integrity"
        Log.i("TakyaJniSample", text)
        view.text = text
        setContentView(view)
    }
}
