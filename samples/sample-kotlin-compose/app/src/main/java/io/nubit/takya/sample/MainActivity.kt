package io.nubit.takya.sample

import android.os.Bundle
import android.util.Log
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import io.nubit.takya.runtime.TakyaIntegrity
import io.nubit.takya.runtime.TakyaKeep
import io.nubit.takya.runtime.TakyaNativeBridge

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val integrity = TakyaIntegrity.check(this)
        Log.i("TakyaSample", integrity.toString())
        val native =
            if (TakyaNativeBridge.isAvailable()) {
                "jni tracerPid=${TakyaNativeBridge.readTracerPid()}"
            } else {
                "jni unavailable"
            }
        val label = ApiClient.displayLabel() + " | integrity.valid=${integrity.valid} | $native"
        setContent {
            MaterialTheme {
                Text(text = label)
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

    @TakyaKeep
    fun kept(): String = "kept-by-annotation-takya"
}
