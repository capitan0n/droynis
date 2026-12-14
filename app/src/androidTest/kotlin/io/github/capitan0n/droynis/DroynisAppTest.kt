package io.github.capitan0n.droynis

import androidx.compose.ui.test.assertIsOff
import androidx.compose.ui.test.assertIsOn
import androidx.compose.ui.test.assertIsSelected
import androidx.compose.ui.test.hasScrollToIndexAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToIndex
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.performTextInput
import androidx.test.ext.junit.runners.AndroidJUnit4
import io.github.capitan0n.droynis.checks.adb.adbChecks
import io.github.capitan0n.droynis.checks.base.SecurityPatchAgeCheck
import io.github.capitan0n.droynis.checks.base.SmsAccessCheck
import io.github.capitan0n.droynis.checks.base.UsbDebuggingCheck
import io.github.capitan0n.droynis.checks.base.baseChecks
import io.github.capitan0n.droynis.checks.root.rootChecks
import io.github.capitan0n.droynis.checks.shizuku.shizukuChecks
import io.github.capitan0n.droynis.platform.AndroidPlatform
import io.github.capitan0n.droynis.ui.CATALOG_LIST_TAG
import io.github.capitan0n.droynis.ui.CHECKS_LIST_TAG
import io.github.capitan0n.droynis.ui.CHECKS_SEARCH_TAG
import io.github.capitan0n.droynis.ui.DEVICE_LIST_TAG
import io.github.capitan0n.droynis.ui.HELP_LIST_TAG
import io.github.capitan0n.droynis.ui.REPORTS_LIST_TAG
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/** Launches the real app: probes, scanner, scoring and UI together. */
@RunWith(AndroidJUnit4::class)
class DroynisAppTest {

    @get:Rule
    val compose = createAndroidComposeRule<DroynisActivity>()

    private fun text(id: Int) = compose.activity.getString(id)

    private fun waitForScan() {
        // The gauge reads "/ 100" once the first scan has finished; before, it shows the logo.
        compose.waitUntil(SCAN_TIMEOUT_MS) {
            compose.onAllNodesWithText(text(R.string.score_out_of)).fetchSemanticsNodes().isNotEmpty()
        }
    }

    @Test
    fun reviewGroupsSeparateConfigurationBehaviorAndOptionalHashMatches() {
        waitForScan()
        compose.onNode(hasScrollToIndexAction()).performScrollToNode(hasText(text(R.string.app_review_title)))
        compose.onNodeWithText(text(R.string.app_review_title)).performClick()
        compose.onNodeWithText(text(R.string.trusted_title)).performClick()
        compose.onNodeWithContentDescription(text(R.string.navigate_back)).performClick()
        compose.onNodeWithText(text(R.string.app_review_title)).assertExists()
        for (group in listOf(R.string.review_config_title, R.string.review_behavior_title, R.string.review_hash_title)) {
            compose.onNodeWithText(text(group)).performScrollTo().performClick().assertIsSelected()
        }
        compose.onNodeWithText(text(R.string.apk_not_checked)).assertExists()
        compose.onNode(hasScrollToIndexAction()).performScrollToNode(hasText(text(R.string.apk_select)))
        compose.onNodeWithText(text(R.string.apk_select)).assertExists()
    }

    @Test
    fun checksTabListsEveryCheckAndOpensItsDetails() {
        waitForScan()
        compose.onNodeWithText(text(R.string.tab_checks)).performClick()

        val list = compose.onNodeWithTag(CHECKS_LIST_TAG)
        val checks = AndroidPlatform(compose.activity).use { baseChecks(it) + adbChecks(it) + shizukuChecks(it) + rootChecks(it) }
        for (title in checks.map { it.spec.title }) {
            list.performScrollToNode(hasText(title))
        }

        val usb = checks.single { it is UsbDebuggingCheck }.spec.title
        list.performScrollToNode(hasText(usb))
        compose.onNodeWithText(usb).performClick()
        compose.onNodeWithText(text(R.string.detail_why)).assertExists()
        assertTrue(
            "the evidence should name the setting it read",
            compose.onAllNodesWithText(UsbDebuggingCheck.ADB_ENABLED).fetchSemanticsNodes().isNotEmpty(),
        )

        compose.onNodeWithContentDescription(text(R.string.navigate_back)).performClick()
        compose.onNodeWithTag(CHECKS_LIST_TAG).assertExists()
    }

    @Test
    fun deviceReportsAndHelpTabsShowTheirSections() {
        waitForScan()

        compose.onNodeWithText(text(R.string.tab_device)).performClick()
        // Device details first, then the network inspector.
        compose.onNodeWithText(text(R.string.tools_device)).assertExists()
        // A lazy list composes only what is on screen: bring the network inspector into view first.
        compose.onNodeWithTag(DEVICE_LIST_TAG).performScrollToNode(hasText(text(R.string.tools_network)))
        compose.onNodeWithText(text(R.string.tools_network)).assertExists()
        // IP addresses start hidden; the eye shows them and hides them again.
        compose.onNodeWithContentDescription(text(R.string.net_show_addresses)).performClick()
        compose.onNodeWithContentDescription(text(R.string.net_hide_addresses)).performClick()
        compose.onNodeWithContentDescription(text(R.string.net_show_addresses)).assertExists()

        compose.onNodeWithText(text(R.string.tab_reports)).performClick()
        val reports = compose.onNodeWithTag(REPORTS_LIST_TAG)
        compose.onNodeWithText(text(R.string.report_history_title)).assertExists()
        reports.performScrollToNode(hasText(text(R.string.tools_report)))
        compose.onNodeWithText(text(R.string.tools_report)).assertExists()
        reports.performScrollToNode(hasText(text(R.string.tools_schedule)))
        compose.onNodeWithText(text(R.string.tools_schedule)).assertExists()

        compose.onNodeWithText(text(R.string.tab_help)).performClick()
        compose.onNodeWithTag(HELP_LIST_TAG).performScrollToNode(hasText(text(R.string.help_legend)))
        compose.onNodeWithText(text(R.string.help_legend)).assertExists()
    }

    @Test
    fun aboutScreenShowsTheAuthorAndFeedbackAddress() {
        waitForScan()

        compose.onNodeWithContentDescription(text(R.string.more_options)).performClick()
        compose.onNodeWithText(text(R.string.menu_about)).performClick()
        // The handle is also in the GitHub link and the e-mail address: match the author line itself.
        compose.onNodeWithText("${AppInfo.AUTHOR} – ${AppInfo.HANDLE}").assertExists()
        compose.onNodeWithText(AppInfo.FEEDBACK_EMAIL).assertExists()
        compose.onNodeWithText(text(R.string.about_antivirus_limit)).assertExists()

        // The Help tab links to the same page.
        compose.onNodeWithContentDescription(text(R.string.navigate_back)).performClick()
        compose.onNodeWithText(text(R.string.tab_help)).performClick()
        compose.onNodeWithText(text(R.string.about_title)).performClick()
        compose.onNodeWithText(AppInfo.FEEDBACK_EMAIL).assertExists()
    }

    @Test
    fun checksCanBeFilteredByTier() {
        waitForScan()
        compose.onNodeWithText(text(R.string.tab_checks)).performClick()

        compose.onNodeWithText(text(R.string.tier_adb)).performClick()
        val (adb, patch) = AndroidPlatform(compose.activity).use { platform ->
            adbChecks(platform).first().spec.title to
                baseChecks(platform).single { it is SecurityPatchAgeCheck }.spec.title
        }
        compose.onNodeWithText(adb).assertExists()
        compose.onNodeWithText(patch).assertDoesNotExist()
    }

    @Test
    fun searchFindsTheChecksAboutATopic() {
        waitForScan()
        compose.onNodeWithText(text(R.string.tab_checks)).performClick()

        compose.onNodeWithTag(CHECKS_SEARCH_TAG).performTextInput("sms")
        val (sms, patch) = AndroidPlatform(compose.activity).use { platform ->
            val checks = baseChecks(platform)
            checks.single { it is SmsAccessCheck }.spec.title to checks.single { it is SecurityPatchAgeCheck }.spec.title
        }
        // Other checks mention SMS too, so this one can sit below the fold of the lazy list.
        compose.onNodeWithTag(CHECKS_LIST_TAG).performScrollToNode(hasText(sms))
        compose.onNodeWithText(sms).assertExists()
        compose.onNodeWithText(patch).assertDoesNotExist()

        compose.onNodeWithTag(CHECKS_LIST_TAG).performScrollToIndex(0)
        compose.onNodeWithContentDescription(text(R.string.clear_search)).performClick()
        compose.onNodeWithTag(CHECKS_LIST_TAG).performScrollToNode(hasText(patch))
    }

    @Test
    fun catalogListsTheTiersAndHowToSetThemUp() {
        waitForScan()

        compose.onNodeWithContentDescription(text(R.string.more_options)).performClick()
        compose.onNodeWithText(text(R.string.catalog_title)).performClick()
        compose.onNodeWithText(text(R.string.tier_base_body)).assertExists()

        compose.onNodeWithText(text(R.string.tier_adb)).performClick()
        // Without adb grants the ADB tab offers the setup commands.
        compose.onNodeWithText("pm grant", substring = true).assertExists()

        // The Shizuku tab always explains how to set Shizuku up, whatever its state on this phone.
        compose.onNodeWithText(text(R.string.tier_shizuku)).performClick()
        compose.onNodeWithText(text(R.string.tier_shizuku_body)).assertExists()

        compose.onNodeWithText(text(R.string.tier_root)).performClick()
        compose.onNodeWithText(text(R.string.tier_root_note)).assertExists()
        // Root stays off until the user turns it on, so no root manager prompt appears in tests.
        compose.onNodeWithText(text(R.string.root_allow)).assertExists()
    }

    @Test
    fun helpAccessSetupAndCatalogOpenDifferentDestinations() {
        waitForScan()
        compose.onNodeWithText(text(R.string.tab_help)).performClick()
        compose.onNodeWithText(text(R.string.help_access_setup)).assertExists()

        val root = text(R.string.tier_root)
        val rootSetup = compose.activity.getString(R.string.help_access_action_description, text(R.string.help_access_set_up), root)
        compose.onNodeWithContentDescription(rootSetup).performClick()
        compose.onNodeWithText(compose.activity.getString(R.string.help_access_tier_title, root)).assertExists()
        compose.onNodeWithText(text(R.string.tier_root_body)).assertExists()
        compose.onNodeWithContentDescription(text(R.string.navigate_back)).performClick()
        compose.onNodeWithTag(HELP_LIST_TAG).assertExists()

        val adb = text(R.string.tier_adb)
        val adbCatalog = compose.activity.getString(R.string.help_access_action_description, text(R.string.help_access_catalog), adb)
        compose.onNodeWithContentDescription(adbCatalog).performClick()
        compose.onNodeWithTag(CATALOG_LIST_TAG).assertExists()
        compose.onNodeWithText(adb).assertIsSelected()
        compose.onNodeWithContentDescription(text(R.string.navigate_back)).performClick()
        compose.onNodeWithTag(HELP_LIST_TAG).assertExists()
    }

    @Test
    fun mutingACheckTakesItOutOfTheScoreAndBackIn() {
        waitForScan()
        compose.onNodeWithText(text(R.string.tab_checks)).performClick()
        val patch = AndroidPlatform(compose.activity).use { platform ->
            baseChecks(platform).single { it is SecurityPatchAgeCheck }.spec.title
        }
        compose.onNodeWithTag(CHECKS_LIST_TAG).performScrollToNode(hasText(patch))
        compose.onNodeWithText(patch).performClick()

        val mute = compose.onNodeWithText(text(R.string.detail_mute_body))
        mute.performScrollTo().performClick()
        mute.assertIsOn()
        compose.onNodeWithContentDescription(text(R.string.navigate_back)).performClick()
        compose.onNodeWithText("${text(R.string.muted)} 1").assertExists() // the Muted filter chip

        compose.onNodeWithTag(CHECKS_LIST_TAG).performScrollToNode(hasText(patch))
        compose.onNodeWithText(patch).performClick()
        mute.performScrollTo().performClick() // unmute, so other tests start clean
        mute.assertIsOff()
    }

    private companion object {
        const val SCAN_TIMEOUT_MS = 20_000L
    }
}
