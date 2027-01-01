# Verify your download

Every release can be checked before you run it, without trusting the download page. A
release carries:

| File | What it proves |
|---|---|
| `SHA256SUMS`, `SHA512SUMS` | Each archive's checksum. A match proves the file is unchanged since the checksums were made |
| Build-provenance attestation | A Sigstore-signed statement, made by GitHub Actions, that names the exact source revision and workflow that built each archive (SLSA provenance) |
| `*.cdx.json` | CycloneDX software bills of materials: every Rust crate inside the binaries, with versions and licenses |
| `BUILD-INFO.txt` | The compiler versions, the source revision and the build time |

The release tag is signed, and releases are immutable: once published, their files cannot
be replaced.

## 1. Check the checksum

Download the archive for your system and the `SHA512SUMS` file into the same folder, then
open a terminal there.
The commands below name version 0.1.4; use the version you downloaded.

**macOS**

```sh
grep ' secure-ai-theory-v0.1.4-macos-universal.zip$' SHA512SUMS | shasum -a 512 -c -
```

**Linux**

```sh
sha512sum -c --ignore-missing SHA512SUMS
```

**Windows (PowerShell)**

```powershell
$file = 'secure-ai-theory-v0.1.4-windows-x86_64.zip'
$expected = (Select-String -Path SHA512SUMS -Pattern ([regex]::Escape($file))).Line.Split(' ')[0]
(Get-FileHash $file -Algorithm SHA512).Hash.ToLower() -eq $expected
```

You should see `OK` (macOS, Linux) or `True` (Windows). Anything else means the file is
not the one that was published: delete it and download it again.

A checksum on its own only proves the file matches the checksum file you downloaded from
the same place. Step 2 proves where both came from.

## 2. Check the build provenance

With the GitHub CLI installed:

```sh
gh attestation verify secure-ai-theory-v0.1.4-macos-universal.zip --repo RobS96/secure-ai-theory
```

This checks the Sigstore signature, that the certificate was issued to this repository's
release workflow, and that the attested checksum matches your file. The attestation
bundle is also attached to the release, so you can verify offline with
`gh attestation verify --bundle`.

## 3. Optional: check the source

Clone the repository and verify the release tag's signature (`git tag -v v0.1.4`), then
compare the revision in `BUILD-INFO.txt` with the tag. To rebuild from source, follow
`docs/usage.md`. Rust builds are not yet bit-for-bit reproducible, so compare behavior
and the bill of materials rather than checksums.

## Opening the app the first time

The binaries are not signed with a paid Apple Developer ID or a Windows Authenticode
certificate, so your system warns on first launch. Verify the download first (steps 1 and
2), then:

- **macOS:** open the app once, dismiss the warning, then go to System Settings ›
  Privacy & Security and choose "Open Anyway" next to the message about Secure AI Theory.
- **Windows:** in the SmartScreen window, choose "More info", then "Run anyway".
  If the program is refused with "Access is denied" instead, look in Windows Security under
  Protection history. Microsoft Defender's optional rule "Use advanced protection against
  ransomware" also blocks harmless programs that few people have run yet. It can block
  `sait-gui.exe` and `sait.exe`, most likely in the first days after a release. Leave the
  rule on. Keep using the version that you have, or try the new one again after a few days.
  An administrator can exclude a program, but depending on how that is set up the exclusion
  can cover Defender's other attack surface reduction rules too, and any file put at that path.
- **Linux:** extract the archive and run `./sait-gui`. You may need to mark it executable
  with `chmod +x sait-gui`.

## Checking other files later

The app's **Verify a download** page works out SHA-256 and SHA-512 checksums of any file
you drop on it and compares them with a published value. Use it for later downloads. It
cannot vouch for itself, which is why the first check uses your operating system's own
tools.
