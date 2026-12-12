# Android reference configuration

`amapi-policy.json` is a policy body for the
[Android Management API](https://developers.google.com/android/management/reference/rest/v1/enterprises.policies)
(`enterprises.policies.patch`). It applies to fully managed devices and to work
profiles; an EMM that uses the API directly or through its own console applies the
same fields. `sait` does not run on Android, so confirm compliance in your EMM's
device report (`nonComplianceDetails`).

| Field | Value | Why | Controls |
|---|---|---|---|
| `passwordPolicies[].passwordQuality` | `COMPLEXITY_HIGH` | Android 12+ complexity bucket: a long PIN or an alphanumeric password | SAI-C-03 |
| `systemUpdate.type` | `AUTOMATIC` | Install system updates as soon as they arrive | SAI-C-05 |
| `autoDateAndTimeZone` | `AUTO_DATE_AND_TIME_ZONE_ENFORCED` | Correct time for TLS and log integrity | SAI-C-10 |
| `advancedSecurityOverrides.untrustedAppsPolicy` | `DISALLOW_INSTALL` | No sideloading | SAI-C-12 |
| `advancedSecurityOverrides.googlePlayProtectVerifyApps` | `VERIFY_APPS_ENFORCED` | App scanning stays on | SAI-C-12 |
| `advancedSecurityOverrides.developerSettings` | `DEVELOPER_SETTINGS_DISABLED` | No USB debugging or developer options | SAI-C-06 |
| `advancedSecurityOverrides.commonCriteriaMode` | `COMMON_CRITERIA_MODE_ENABLED` | The Common Criteria hardening profile (stricter key and Wi-Fi handling) | SAI-U-04 |
| `advancedSecurityOverrides.mtePolicy` | `MTE_ENFORCED` | Memory Tagging Extension on supported hardware (reboot needed) | SAI-C-06 |
| `advancedSecurityOverrides.contentProtectionPolicy` | `CONTENT_PROTECTION_ENFORCED` | Scans for deceptive apps | SAI-C-12 |
| `deviceConnectivityManagement.usbDataAccess` | `DISALLOW_USB_DATA_TRANSFER` | No USB data exfiltration | SAI-C-03 |
| `assistContentPolicy` | `ASSIST_CONTENT_DISALLOWED` | Android 15+: screen content is not sent to the assistant app (on-screen AI features) | SAI-O-04, SAI-C-07 |
| `screenCaptureDisabled` | `true` | No screenshots or screen recording; Google's reference notes it also blocks Circle to Search | SAI-C-07 |
| `crossProfilePolicies.crossProfileCopyPaste` | `COPY_FROM_WORK_TO_PERSONAL_DISALLOWED` | Work text cannot be pasted into a personal AI app | SAI-O-01 |
| `crossProfilePolicies.crossProfileDataSharing` | `DATA_SHARING_FROM_WORK_TO_PERSONAL_DISALLOWED` | Work files cannot be shared to personal apps | SAI-O-01 |

Field names and enum values were checked against the API reference on 2026-12-11.

## Before deploying

- `commonCriteriaMode` and `mtePolicy` change device behaviour. Test them on
  your hardware first; `mtePolicy` needs a device that supports MTE.
- To allow an organization-approved AI assistant, add it to `applications` with an
  install type and managed configuration. Leave consumer assistants out of the
  work profile.
- Do the post-quantum TLS work on the servers your apps reach (see `configs/edge`).
  Android's platform TLS stack is not configured by policy.
