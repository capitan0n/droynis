package io.github.capitan0n.droynis.platform.root

/**
 * Read-only: --print-rules loads /sys/fs/selinux/policy by default. No --live, --apply,
 * --magisk, statements or save option is passed. Filter before the shared shell collects output:
 * a full Android policy can be much larger than the shell's output limit. The dump format is
 * defined by SePolicy::print_rules in topjohnwu/Magisk/native/src/sepolicy/sepolicy.cpp.
 */
internal object SelinuxDomainCommands {
    val READ = """
        (
            set -o pipefail || exit 1
            mode=${'$'}(getenforce) || exit 1
            case "${'$'}mode" in Enforcing|Permissive) ;; *) echo "SELinux is disabled or its mode is unreadable"; exit 1 ;; esac
            root_context=${'$'}(cat /proc/self/attr/current) || exit 1
            tool=${'$'}(command -v magiskpolicy 2>/dev/null)
            if [ -z "${'$'}tool" ]; then
                for candidate in /data/adb/magisk/magiskpolicy /debug_ramdisk/magiskpolicy /sbin/magiskpolicy; do
                    if [ -x "${'$'}candidate" ]; then tool=${'$'}candidate; break; fi
                done
            fi
            if [ -z "${'$'}tool" ]; then echo "No compatible live-policy reader (magiskpolicy) is available"; exit 1; fi
            policy_awk() {
                if command -v awk >/dev/null 2>&1; then awk "${'$'}@"
                elif [ -x /data/adb/magisk/busybox ]; then /data/adb/magisk/busybox awk "${'$'}@"
                else echo "No policy output filter is available" >&2; return 1
                fi
            }
            printf 'mode=%s\nroot_context=%s\n' "${'$'}mode" "${'$'}root_context"
            "${'$'}tool" --print-rules | policy_awk '
                function name(s) { return s ~ /^[A-Za-z_][A-Za-z0-9_.-]*${'$'}/ && length(s) <= 255 }
                NF == 0 { next }
                ${'$'}1 == "attribute" {
                    if (NF != 2 || !name(${'$'}2)) bad = "invalid attribute declaration"
                    if (${'$'}2 == "domain") domain_attribute = 1
                    next
                }
                ${'$'}1 == "type" {
                    if (NF < 4 || !name(${'$'}2) || ${'$'}3 != "{" || ${'$'}NF != "}") {
                        bad = "invalid type declaration"; next
                    }
                    for (i = 4; i < NF; ++i) {
                        if (!name(${'$'}i)) bad = "invalid type attribute"
                        if (${'$'}i == "domain") domains[${'$'}2] = 1
                    }
                    next
                }
                ${'$'}1 == "permissive" {
                    if (NF != 2 || !name(${'$'}2)) bad = "invalid permissive declaration"
                    permissive[${'$'}2] = 1
                    next
                }
                ${'$'}1 ~ /^(allow|auditallow|dontaudit|allowxperm|auditallowxperm|dontauditxperm|type_transition|type_change|type_member|genfscon)${'$'}/ {
                    rules += 1
                    next
                }
                { if (!bad) bad = "unrecognized statement on line " NR }
                END {
                    if (bad) { print "policy inventory: " bad; exit 1 }
                    if (!domain_attribute || !domains["init"] || rules == 0) {
                        print "policy inventory: missing domain definitions or rules"; exit 1
                    }
                    for (d in permissive) {
                        if (!domains[d] || ++count > 512) {
                            print "policy inventory: invalid or excessive permissive domains"; exit 1
                        }
                    }
                    print "policy=complete"
                    for (d in permissive) printf "domain\t%s\n", d
                    print "end"
                }
            ' || exit 1
            after=${'$'}(getenforce) || exit 1
            [ "${'$'}mode" = "${'$'}after" ] || exit 1
        )
    """.trimIndent()
}
