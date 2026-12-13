package io.github.capitan0n.droynis.platform

import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import io.github.capitan0n.droynis.core.Reading
import io.github.capitan0n.droynis.core.Source
import org.xmlpull.v1.XmlPullParser

private const val ANDROID_NS = "http://schemas.android.com/apk/res/android"
private val QUERY_SOURCE = Source("AssetManager.openXmlResourceParser(AndroidManifest.xml) / queries / intent")

/** Read the base manifest as compiled XML, without loading the other app's code. */
@Suppress("DEPRECATION") // The ApplicationInfoFlags overload requires API 33.
internal fun PackageManager.broadAppQuery(packageName: String): Reading<Boolean> = probe(QUERY_SOURCE) {
    // AssetManager otherwise searches the last split first, which can return a configuration manifest.
    val base = ApplicationInfo(getApplicationInfo(packageName, 0)).apply {
        splitSourceDirs = null
        splitPublicSourceDirs = null
    }
    getResourcesForApplication(base).assets.openXmlResourceParser("AndroidManifest.xml").use { xml ->
        Reading.Value(xml.hasBroadAppQuery(packageName), QUERY_SOURCE)
    }
}

/** Match only queries/intent declarations, never an app's own launcher activity or a named package. */
internal fun XmlPullParser.hasBroadAppQuery(packageName: String): Boolean {
    // Android's compiled XML parser can emit START_DOCUMENT on the first next() call.
    while (eventType != XmlPullParser.START_TAG) {
        require(next() != XmlPullParser.END_DOCUMENT) { "Empty manifest" }
    }
    require(name == "manifest" && getAttributeValue(null, "package") == packageName &&
        getAttributeValue(null, "split").isNullOrEmpty()) { "Expected the base manifest for $packageName" }
    var inQueries = false
    var inIntent = false
    var main = false
    var restricted = false
    while (true) {
        when (next()) {
            XmlPullParser.START_TAG -> when (depth) {
                2 -> inQueries = name == "queries"
                3 -> {
                    inIntent = inQueries && name == "intent"
                    main = false
                    restricted = false
                }
                4 -> if (inIntent) {
                    val value = getAttributeValue(ANDROID_NS, "name")
                    when (name) {
                        "action" -> main = value == "android.intent.action.MAIN"
                        "category" -> if (value != "android.intent.category.LAUNCHER") restricted = true
                        "data" -> restricted = true
                    }
                }
            }
            XmlPullParser.END_TAG -> {
                if (depth == 3 && inIntent && main && !restricted) return true
                if (depth == 1) return false
            }
            XmlPullParser.END_DOCUMENT -> error("Incomplete manifest")
        }
    }
}
