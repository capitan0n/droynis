package io.github.capitan0n.droynis.platform

import android.accessibilityservice.AccessibilityServiceInfo
import android.content.ComponentName
import android.content.Context
import android.os.Build
import android.view.accessibility.AccessibilityManager
import io.github.capitan0n.droynis.checks.base.AccessibilityProbe
import io.github.capitan0n.droynis.checks.base.AppRef
import io.github.capitan0n.droynis.checks.base.EnabledAccessibilityService
import io.github.capitan0n.droynis.core.Reading
import io.github.capitan0n.droynis.core.Source

internal class AndroidAccessibility(
    private val context: Context,
    private val label: (String) -> String,
) : AccessibilityProbe {

    override fun enabledServiceDetails(): Reading<List<EnabledAccessibilityService>> {
        val source = Source("AccessibilityManager.getEnabledAccessibilityServiceList()")
        val manager = context.getSystemService(AccessibilityManager::class.java)
            ?: return Reading.Unsupported("no AccessibilityManager service", source)
        return probe(source) {
            val services = manager.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
            val details = services.map { service ->
                val info = service.resolveInfo?.serviceInfo
                    ?: return@probe Reading.Unavailable("missing enabled service metadata", source)
                val flags = service.capabilities
                EnabledAccessibilityService(
                    app = AppRef(info.packageName, label(info.packageName)),
                    component = ComponentName(info.packageName, info.name).flattenToShortString(),
                    canReadWindowContent = flags and AccessibilityServiceInfo.CAPABILITY_CAN_RETRIEVE_WINDOW_CONTENT != 0,
                    canPerformGestures = flags and AccessibilityServiceInfo.CAPABILITY_CAN_PERFORM_GESTURES != 0,
                    canTakeScreenshots = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                        flags and AccessibilityServiceInfo.CAPABILITY_CAN_TAKE_SCREENSHOT != 0
                    } else null,
                )
            }
            Reading.Value(details.sortedBy { it.component }, source)
        }
    }
}
