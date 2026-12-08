package com.hyperpasskeyfix.aosp

import android.annotation.TargetApi
import android.app.AppComponentFactory
import android.content.Intent
import android.credentials.GetCredentialException
import android.os.Build
import android.os.CancellationSignal
import android.os.Handler
import android.os.Looper
import android.os.OutcomeReceiver
import android.os.Process
import android.os.SystemClock
import android.service.credentials.BeginGetCredentialRequest
import android.service.credentials.BeginGetCredentialResponse
import android.service.credentials.CredentialProviderService
import android.util.Log
import io.github.libxposed.api.XposedInterface
import java.util.concurrent.atomic.AtomicBoolean

/**
 * 在 Edge 冷启动后的首次通行密钥查询返回空结果时，重试同一次凭据查询。
 *
 * @author qingyu
 * Email: 42611305+buffcow@users.noreply.github.com
 * <p>Create on 2026/12/08 11:26</p>
 */
@TargetApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
internal class EdgePasskeyHooks(private val runtime: HookRuntime) {
    private val coldQueryHandled = AtomicBoolean(false)
    private val mainHandler = Handler(Looper.getMainLooper())

    fun install(componentFactory: AppComponentFactory) {
        val instantiateService = componentFactory.javaClass.getMethod(
            "instantiateService",
            ClassLoader::class.java,
            String::class.java,
            Intent::class.java,
        )

        // Edge loads the provider from an isolated split. Use the class Android actually creates.
        var queryHookInstalled = false
        runtime.hook(instantiateService).intercept { chain ->
            val service = chain.proceed()
            if (!queryHookInstalled && chain.getArg(1) == PROVIDER_CLASS && service is CredentialProviderService) {
                queryHookInstalled = runtime.attempt("Edge onBeginGetCredential") {
                    hookQuery(service.javaClass)
                }
            }
            service
        }
    }

    private fun hookQuery(providerClass: Class<out CredentialProviderService>) {
        val beginGet = providerClass.getMethod(
            "onBeginGetCredential",
            BeginGetCredentialRequest::class.java,
            CancellationSignal::class.java,
            OutcomeReceiver::class.java,
        )
        val original = runtime.xposed.getInvoker(beginGet).setType(XposedInterface.Invoker.Type.ORIGIN)

        runtime.hook(beginGet).intercept { chain ->
            val service = chain.thisObject
            if (coldQueryHandled.get() || !providerClass.isInstance(service)) {
                return@intercept chain.proceed()
            }

            val request = chain.getArg(0) as BeginGetCredentialRequest
            val signal = chain.getArg(1) as CancellationSignal
            val processAge = SystemClock.elapsedRealtime() - Process.getStartElapsedRealtime()
            val remainingBudget = COLD_START_BUDGET_MILLIS - processAge
            if (
                processAge < 0 || remainingBudget <= RETRY_DELAY_MILLIS || signal.isCanceled ||
                request.beginGetCredentialOptions.none { it.type == PUBLIC_KEY_CREDENTIAL_TYPE } ||
                !coldQueryHandled.compareAndSet(false, true)
            ) {
                return@intercept chain.proceed()
            }

            @Suppress("UNCHECKED_CAST")
            val callback = chain.getArg(2) as OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException>
            val deadline = SystemClock.uptimeMillis() + remainingBudget
            val retryingCallback = ColdQueryCallback(signal, callback, deadline) { retryCallback ->
                original.invoke(service, request, signal, retryCallback)
            }
            chain.proceed(arrayOf(request, signal, retryingCallback))
        }
    }

    private inner class ColdQueryCallback(
        private val signal: CancellationSignal,
        private val callback: OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException>,
        private val deadline: Long,
        private val query: (OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException>) -> Unit,
    ) : OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException> {
        private val initialResponseReceived = AtomicBoolean(false)

        override fun onResult(result: BeginGetCredentialResponse) {
            if (!initialResponseReceived.compareAndSet(false, true) || signal.isCanceled) return

            val retryAt = SystemClock.uptimeMillis() + RETRY_DELAY_MILLIS
            if (
                !result.isEmpty() || retryAt >= deadline ||
                !mainHandler.postAtTime({ retry(result) }, retryAt)
            ) {
                callback.onResult(result)
            }
        }

        override fun onError(error: GetCredentialException) {
            if (initialResponseReceived.compareAndSet(false, true) && !signal.isCanceled) {
                callback.onError(error)
            }
        }

        private fun retry(emptyResponse: BeginGetCredentialResponse) {
            val completed = AtomicBoolean(false)
            val timeoutToken = Any()
            fun finish(result: BeginGetCredentialResponse) {
                if (!completed.compareAndSet(false, true)) return
                mainHandler.removeCallbacksAndMessages(timeoutToken)
                if (signal.isCanceled) return
                val response = if (SystemClock.uptimeMillis() >= deadline) emptyResponse else result
                callback.onResult(response)
            }

            if (
                signal.isCanceled || SystemClock.uptimeMillis() >= deadline ||
                !mainHandler.postAtTime({ finish(emptyResponse) }, timeoutToken, deadline)
            ) {
                finish(emptyResponse)
                return
            }

            val retryCallback = object : OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException> {
                override fun onResult(result: BeginGetCredentialResponse) = finish(result)

                override fun onError(error: GetCredentialException) = finish(emptyResponse)
            }
            Log.d(MODULE_TAG, "Retrying Edge's empty cold-start passkey query")
            try {
                query(retryCallback)
            } catch (_: Exception) {
                finish(emptyResponse)
            }
        }

        private fun BeginGetCredentialResponse.isEmpty(): Boolean =
            credentialEntries.isEmpty() && actions.isEmpty() && authenticationActions.isEmpty() &&
                remoteCredentialEntry == null
    }

    private companion object {
        const val PROVIDER_CLASS = "org.chromium.chrome.browser.webauthn.edge.PasskeyCredentialProviderService"
        const val PUBLIC_KEY_CREDENTIAL_TYPE = "androidx.credentials.TYPE_PUBLIC_KEY_CREDENTIAL"
        const val COLD_START_BUDGET_MILLIS = 2_000L
        const val RETRY_DELAY_MILLIS = 750L
    }
}
