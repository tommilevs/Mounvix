package com.mounvix.app.data.folderpair

import android.content.Context
import com.mounvix.app.data.feed.FeedRepository
import com.mounvix.app.data.feed.stableFeedProfileKey

/** Uses the existing verified encrypted profile. No separate secret store,
 * copied password preference or initial remote login. Not registered in UI.
 */
internal fun createAndroidLiveFolderPairPreview(context: Context): AndroidLiveFolderPairPreview {
    val repository = FeedRepository.from(context.applicationContext)
    return AndroidLiveFolderPairPreview(context, repository::loadProfile) { profile ->
        LiveProfileIdentity(stableFeedProfileKey(profile.baseUrl, profile.username), profile.baseUrl)
    }
}
