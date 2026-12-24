package com.mounvix.app.data.folderpair

import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.Uri
import android.os.BatteryManager
import android.os.Build
import android.os.SystemClock
import androidx.work.Constraints
import androidx.work.Data
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequest
import androidx.work.WorkManager
import androidx.work.Worker
import androidx.work.WorkerParameters
import java.io.File
import java.util.concurrent.TimeUnit

/**
 * Optional WorkManager bridge; NO registration from app startup, UI or any
 * existing worker. Caller must explicitly opt in for current enrolled pair.
 * Existing WorkManager 2.9 periodic updates are approximate fallback wakes,
 * not exact alarms/file observers. Platform UNMETERED is only a coarse hint;
 * active Wi-Fi/charging/SSID and current profile/grant are rechecked locally.
 */
internal object AndroidFolderPairPreviewWork {
    internal const val INPUT_PAIR = "folderpair-preview-pair"
    internal const val INPUT_REGISTRATION = "folderpair-preview-registration"
    internal const val OUTPUT_STATUS = "folderpair-preview-status"
    internal const val OUTPUT_REASON = "folderpair-preview-reason"

    internal fun registry(context: Context) =
        PreviewWorkRegistrationStore(File(context.applicationContext.noBackupFilesDir,"folderpair-preview-work"))
    internal fun journal(context: Context) =
        PreviewScheduleStore(File(context.applicationContext.noBackupFilesDir,"folderpair-preview-journal"))

    /** Invoke off the UI thread after a real explicit user opt-in. No endpoint
     * request/admission is made. Until signed background provisioning exists,
     * worker can only report ADMISSION_UNAVAILABLE (or constraints blocked).
     */
    fun register(context: Context,policy: FolderPairPreviewSchedulePolicy,explicitOptIn: Boolean): WorkRegistrationOutcome {
        if(!explicitOptIn || !policy.enabled)return WorkRegistrationOutcome.DENIED
        val app=context.applicationContext
        val facade=createAndroidLiveFolderPairPreview(app)
        val profile=facade.currentProfileIdentity()?:return WorkRegistrationOutcome.DENIED
        val current=facade.load()
        val config=(current as? LiveConfigRead.Saved)?.config?:return WorkRegistrationOutcome.DENIED
        if(!hasReadGrant(app,config))return WorkRegistrationOutcome.DENIED
        return try{
            FolderPairPreviewWorkCoordinator(registry(app),journal(app),AndroidPreviewWorkPort(app))
                .register(config,profile,current,policy,true,System.currentTimeMillis())
        }catch(_:Exception){WorkRegistrationOutcome.UNAVAILABLE}
    }

    /** Explicit per-pair cancel, no global WorkManager cancellation. */
    fun cancel(context:Context,pairId:String):WorkRegistrationOutcome {
        if(!validWorkId(pairId))return WorkRegistrationOutcome.DENIED
        val app=context.applicationContext
        return try{FolderPairPreviewWorkCoordinator(registry(app),journal(app),AndroidPreviewWorkPort(app)).cancel(pairId)}
        catch(_:Exception){WorkRegistrationOutcome.UNAVAILABLE}
    }

    internal fun hasReadGrant(context:Context,config:LiveFolderPairConfig):Boolean =
        try{AndroidSafReadOnlyTree.create(context,Uri.parse(config.safTreeUri))?.binding==config.localBinding}
        catch(_:RuntimeException){false}

    internal fun environment(context: Context): PreviewEnvironment? {
        val cm = try { context.getSystemService(ConnectivityManager::class.java) }
            catch (_: RuntimeException) { null }
        return PreviewEnvironmentSampler.sample(
            wallClock = System::currentTimeMillis,
            elapsedClock = SystemClock::elapsedRealtime,
            activeNetwork = { (cm ?: throw IllegalStateException()).activeNetwork },
            transports = { network ->
                cm?.getNetworkCapabilities(network)?.let { caps ->
                    val wifi = caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
                    // Public transport flags available on Android 29-34; do not
                    // claim exact Wi-Fi on a platform newer than our known set.
                    val other = caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) ||
                        caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) ||
                        caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) ||
                        caps.hasTransport(NetworkCapabilities.TRANSPORT_BLUETOOTH) ||
                        caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI_AWARE) ||
                        caps.hasTransport(NetworkCapabilities.TRANSPORT_LOWPAN) ||
                        (Build.VERSION.SDK_INT >= 31 && caps.hasTransport(NetworkCapabilities.TRANSPORT_USB)) ||
                        (Build.VERSION.SDK_INT >= 34 && caps.hasTransport(NetworkCapabilities.TRANSPORT_THREAD))
                    PreviewTransportObservation(wifi, other || Build.VERSION.SDK_INT > 34,
                        caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN))
                }
            },
            charging = {
                val battery = context.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
                when (battery?.getIntExtra(BatteryManager.EXTRA_STATUS, BatteryManager.BATTERY_STATUS_UNKNOWN)) {
                    BatteryManager.BATTERY_STATUS_CHARGING, BatteryManager.BATTERY_STATUS_FULL -> ObservedTruth.YES
                    BatteryManager.BATTERY_STATUS_DISCHARGING, BatteryManager.BATTERY_STATUS_NOT_CHARGING -> ObservedTruth.NO
                    else -> ObservedTruth.UNKNOWN
                }
            }
        )
    }
}

private class AndroidPreviewWorkPort(context:Context):PreviewWorkPort {
    private val work=WorkManager.getInstance(context.applicationContext)
    override fun upsert(registration:PreviewWorkRegistration):Boolean { return try{
        if(!registration.active)return false
        val spec=registration.spec
        val constraints=Constraints.Builder()
            .setRequiredNetworkType(if(spec.requireWifi||spec.ssids.isNotEmpty())NetworkType.UNMETERED else NetworkType.CONNECTED)
            .setRequiresCharging(spec.requireCharging)
            .build()
        val data=Data.Builder()
            .putString(AndroidFolderPairPreviewWork.INPUT_PAIR,registration.input.pairId)
            .putString(AndroidFolderPairPreviewWork.INPUT_REGISTRATION,registration.input.registrationId)
            .build()
        val request=PeriodicWorkRequest.Builder(FolderPairPreviewScheduleWorker::class.java,
            spec.fallbackIntervalMs,TimeUnit.MILLISECONDS).setConstraints(constraints).setInputData(data).build()
        work.enqueueUniquePeriodicWork(registration.workName,ExistingPeriodicWorkPolicy.UPDATE,request)
            .result.get(15,TimeUnit.SECONDS)
        true
    }catch(_:Exception){false} }

    override fun cancel(uniqueName:String):Boolean = try{
        work.cancelUniqueWork(uniqueName).result.get(15,TimeUnit.SECONDS)
        true
    }catch(_:Exception){false}
}

/** Local-only background wake. There is intentionally no signed endpoint
 * factory, no foreground admission minting, no network and no mutation.
 * Return success with explicit status instead of retry loops while authority
 * is absent. Journal retains due-but-blocked outcome for a future UI.
 */
class FolderPairPreviewScheduleWorker(context:Context,params:WorkerParameters):Worker(context,params) {
    override fun doWork():Result {
        val outcome=try{
            val pair=inputData.getString(AndroidFolderPairPreviewWork.INPUT_PAIR)
            val registration=inputData.getString(AndroidFolderPairPreviewWork.INPUT_REGISTRATION)
            if(pair==null||registration==null||!validWorkId(pair)||!validWorkId(registration))
                PreviewWorkResult(PreviewWorkStatus.STALE_REGISTRATION)
            else{
                val app=applicationContext
                val facade=createAndroidLiveFolderPairPreview(app)
                FolderPairPreviewWorkRunner(AndroidFolderPairPreviewWork.registry(app),AndroidFolderPairPreviewWork.journal(app))
                    .run(PreviewWorkInput(pair,registration),facade::currentProfileIdentity,facade::load,
                        { AndroidFolderPairPreviewWork.hasReadGrant(app,it) },
                        { AndroidFolderPairPreviewWork.environment(app) },{System.currentTimeMillis()},
                        InventoryCancellation{isStopped||Thread.currentThread().isInterrupted})
            }
        }catch(_:Exception){PreviewWorkResult(PreviewWorkStatus.JOURNAL_UNAVAILABLE)}
        val data=Data.Builder().putString(AndroidFolderPairPreviewWork.OUTPUT_STATUS,outcome.status.name)
        outcome.reason?.let{data.putString(AndroidFolderPairPreviewWork.OUTPUT_REASON,it.name)}
        return Result.success(data.build())
    }
}
