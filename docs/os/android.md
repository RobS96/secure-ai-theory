# Android guide

There is no `sait` for Android: an app cannot read the device's security settings without
being its device-management app. Organizations use the Android Management API policy in
`configs/android/amapi-policy.json`; the
[configuration README](../../configs/android/README.md) explains each field. This page is
for everyone else. Menu names vary between manufacturers.

## Settings to make

| Protection | Where (Pixel names) | Control |
|---|---|---|
| A strong screen lock (a long PIN or a password) | Settings › Security & privacy › Device unlock | SAI-C-03 |
| Automatic system and Google Play system updates | Settings › System › Software updates | SAI-C-05 |
| Google Play Protect | Play Store › your profile › Play Protect | SAI-C-12 |
| Advanced Protection (Android 16 and later), if you might be personally targeted | Settings › Security & privacy › Advanced Protection | SAI-C-06 |
| No apps from unknown sources | Settings › Apps › Special app access › Install unknown apps: all off | SAI-C-12 |
| Developer options off | Settings › System › Developer options | SAI-C-06 |

## AI assistants

The default digital assistant can read what is on the screen when you ask it to. Choose
which assistant that is, and whether it may use screen context, under Settings › Apps ›
Default apps › Digital assistant app. For work devices, the policy's
`assistContentPolicy` keeps screen content from reaching the assistant at all, and the
cross-profile settings stop work text and files reaching personal AI apps (SAI-O-01).

## Before an organization deploys the policy

`commonCriteriaMode` and `mtePolicy` change how the device behaves, and memory tagging
needs a restart and supported hardware. Test both on a few devices first. To allow an
approved AI assistant, add it to the policy's `applications` list rather than loosening
the assistant setting.
