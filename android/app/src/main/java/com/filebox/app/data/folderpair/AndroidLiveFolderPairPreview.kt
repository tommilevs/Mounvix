package com.mounvix.app.data.folderpair

import android.content.Context
import android.net.Uri
import com.mounvix.app.data.feed.FeedProfile
import java.io.File
import java.net.URI

/**
 * Foreground, opt-in foundation only. Only offline enrollment is exposed in settings;
 * preview itself is not called by any app route or scheduler. The sole production factory is
 * wired to the existing encrypted FeedRepository profile; credentials remain
 * in that repository and are only borrowed for one admitted read-only run.
 *
 * Requires a pre-existing user-selected persisted SAF read grant and an
 * explicitly imported public key; save/enroll performs no network request.
 */
internal class AndroidLiveFolderPairPreview(
    context: Context,
    private val loadProfile: () -> FeedProfile?,
    private val identityOf: (FeedProfile) -> LiveProfileIdentity
) {
    private val appContext = context.applicationContext
    private val store = LiveFolderPairConfigStore(File(appContext.noBackupFilesDir, "folderpair-live"))

    fun currentProfileIdentity(): LiveProfileIdentity? = try {
        loadProfile()?.let(identityOf)
    } catch (_: Exception) { null }

    fun load(): LiveConfigRead { return try {
        val profile = loadProfile() ?: return LiveConfigRead.Unavailable
        store.load(identityOf(profile).key)
    } catch (_: Exception) { LiveConfigRead.Unavailable } }

    /** Create offline enrollment metadata only; caller explicitly saves it.
     * No SAF picker/grant acquisition or remote probe.
     */
    fun enroll(treeUri: Uri, remoteRootUri: String, remoteRootId: String,
               publicPin: String, direction: PairDirection): LiveFolderPairConfig? { return try {
        val profile = loadProfile() ?: return null
        val identity = identityOf(profile)
        val local = AndroidSafReadOnlyTree.create(appContext, treeUri) ?: return null
        val config = LiveFolderPairConfig.enroll(identity, treeUri.toString(), remoteRootUri, remoteRootId, publicPin, direction)
        config.takeIf { local.binding == it.localBinding }
    } catch (_: Exception) { null } }

    fun save(config: LiveFolderPairConfig, expected: LiveConfigRead, replaceEnrollment: Boolean = false): Boolean { return try {
        val profile = loadProfile() ?: return false
        if (AndroidSafReadOnlyTree.create(appContext, Uri.parse(config.safTreeUri))?.binding != config.localBinding)
            return false
        store.save(config, identityOf(profile), expected, replaceEnrollment)
    } catch (_: Exception) { false } }

    /** Explicitly remove only this profile's saved local enrollment; no grant
     * acquisition/release, endpoint access, history or scheduling changes.
     */
    fun forget(expected: LiveConfigRead, explicitConfirmation: Boolean): Boolean = try {
        val profile = loadProfile()
        profile != null && store.forget(identityOf(profile), expected, explicitConfirmation)
    } catch (_: Exception) { false }

    /** Must be called off the UI thread after explicit current user request
     * AND trusted deployment/provisioning confirmation; no admission, no I/O
     * to remote endpoints. The strict signed verifier remains mandatory.
     */
    fun preview(config: LiveFolderPairConfig, admission: LivePreviewAdmission?,
                history: FolderPairState? = null,
                cancellation: InventoryCancellation = InventoryCancellation.NONE): LiveFolderPairResult =
        LiveFolderPairPreviewRunner.run(config, admission,
            currentProfile = { loadProfile()?.let(identityOf) },
            currentConfig = { store.load(config.profileKey) },
            endpoints = endpointFactory@{
                val profile = loadProfile() ?: return@endpointFactory null
                if (!config.matchesProfile(identityOf(profile)) || profile.password.isBlank() || profile.username.isBlank())
                    return@endpointFactory null
                val local = AndroidSafReadOnlyTree.create(appContext, Uri.parse(config.safTreeUri))
                    ?: return@endpointFactory null
                if (local.binding != config.localBinding) return@endpointFactory null
                val root = URI(config.remoteRootUri)
                val verifier = SignedDavProofVerifier(config.remoteRootId, config.pinBytes())
                val remote = WebDavFolderPairEndpoint(config.remoteRootId, root,
                    OkHttpFolderPairTransport(root, profile.username, profile.password, verifier))
                LivePreviewEndpoints(SafFolderPairEndpoint(local), remote)
            },
            history = history, cancellation = cancellation)
}
