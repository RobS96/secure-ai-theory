# iPhone and iPad guide

There is no `sait` for iPhone or iPad: iOS does not let an app read another app's
settings, and the project does not ship a native app. Use the steps below, and the
configurations in `configs/ios/`, which you can read and copy in the desktop app under
"Recommended settings".

## Settings to make

| Protection | Where | Control |
|---|---|---|
| A strong passcode (six digits at least; an alphanumeric one is better) | Settings › Face ID & Passcode (or Touch ID & Passcode) › Change Passcode › Passcode Options | SAI-C-03 |
| Stolen Device Protection | Settings › Face ID & Passcode › Stolen Device Protection | SAI-C-03 |
| Automatic updates, including Security Responses | Settings › General › Software Update › Automatic Updates | SAI-C-05 |
| Advanced Data Protection for iCloud (end-to-end encryption for most iCloud data) | Settings › your name › iCloud › Advanced Data Protection | SAI-C-03 |
| Lockdown Mode, if you might be personally targeted | Settings › Privacy & Security › Lockdown Mode | SAI-C-06 |

## Apple Intelligence and outside AI services

Settings › Apple Intelligence & Siri shows the features and any extensions (such as
ChatGPT) that send requests to an outside service. Turn off extensions you do not use.
Turn off "Allow Siri When Locked" (on the Siri settings page) so nobody can ask Siri
anything from the lock screen.

## For organizations

- The profile `configs/ios/secure-ai-ios.mobileconfig` sets the passcode policy,
  encrypted backups and the AI restrictions that still work as profile keys.
- Apple deprecated the older AI restriction keys in iOS 26.4. The supported replacements
  are the declarations in `configs/ios/ddm/`, which need a **supervised** device. Personal
  devices enrolled through User Enrollment cannot receive them.
- The [configuration README](../../configs/ios/README.md) lists every key and the control
  it serves.
