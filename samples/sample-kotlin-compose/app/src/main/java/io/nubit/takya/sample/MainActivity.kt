package io.nubit.takya.sample

import android.os.Bundle
import android.util.Log
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Column
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import io.nubit.takya.runtime.TakyaAssets
import io.nubit.takya.runtime.TakyaIntegrity
import io.nubit.takya.runtime.TakyaIntegrityException
import io.nubit.takya.runtime.TakyaKeep
import io.nubit.takya.runtime.TakyaNativeBridge

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // `fail_fast` throws: the builds with -PtakyaSampleTampered and -PtakyaSampleStrict pin
        // that policy.
        val integrity =
            try {
                TakyaIntegrity.check(this)
            } catch (e: TakyaIntegrityException) {
                Log.i("TakyaSample", "integrity=aborted")
                e.result
            }
        Log.i("TakyaSample", integrity.toString())
        Log.i("TakyaSample", ProbeCases.run())
        Log.i("TakyaSample", ProbeCases.expected())
        Log.i("TakyaSample", "endpoint=" + ApiClient.endpoint())
        val native =
            if (TakyaNativeBridge.isAvailable()) {
                "jni tracerPid=${TakyaNativeBridge.readTracerPid()}"
            } else {
                "jni unavailable"
            }
        val label = ApiClient.displayLabel() + " | integrity.valid=${integrity.valid} | $native"
        val cases = StringCases.all() + FlattenCases.all() + ArithmeticCases.all() + VmCases.all()
        cases.forEach { Log.i("TakyaSample", it) }
        // Whitelisted in `resourceObfuscation`, so the lookup by name must keep working.
        val identifierFound = resources.getIdentifier("app_name", "string", packageName) != 0
        Log.i("TakyaSample", "identifier=$identifierFound")
        val assetText =
            TakyaAssets.open(this, "secret/hello.txt").bufferedReader().use { reader ->
                reader.readText().trim()
            }
        Log.i("TakyaSample", "asset=$assetText")
        Log.i("TakyaSample", EncryptedCases.load(this))
        setContent {
            MaterialTheme {
                var taps by remember { mutableIntStateOf(0) }
                Column {
                    Text(text = label)
                    for (case in cases) {
                        Text(text = case)
                    }
                    Text(text = "identifier=$identifierFound")
                    Button(onClick = { taps++ }) {
                        Text(text = "tap-counter")
                    }
                    // Decodes again on every recomposition.
                    val recomposed = ApiClient.recomposed(taps)
                    SideEffect { Log.i("TakyaSample", recomposed) }
                    Text(text = recomposed)
                }
            }
        }
    }
}

/**
 * Kept as its own class so R8 cannot inline the secret into AndroidX Compose code.
 * Takya encrypts these literals after R8; `@TakyaKeep` leaves the control value in clear text.
 */
object ApiClient {
    fun displayLabel(): String = endpoint()

    fun endpoint(): String = "https://api.takya.example/v1/sample-secret"

    fun recomposed(taps: Int): String = "recomposed-$taps-times"

    @TakyaKeep
    fun kept(): String = "kept-by-annotation-takya"
}
