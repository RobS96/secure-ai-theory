# Bundled fonts

The desktop app embeds two typefaces so that its reading settings work the same on every
platform, offline. Both are distributed unmodified under the
[SIL Open Font License 1.1](https://openfontlicense.org/); each license text sits next to
its fonts.

| File | Upstream | git blob SHA-1 (matches upstream) | SHA-256 |
|---|---|---|---|
| `AtkinsonHyperlegible-Regular.ttf` | [google/fonts `ofl/atkinsonhyperlegible`](https://github.com/google/fonts/tree/main/ofl/atkinsonhyperlegible) | `b3cc4200fcf09d600eac74002ab4ea65b404a536` | `7fb917c89019896d0b52ee84b7cbb3304c18cb90b19a62f5e32712bd23e97669` |
| `AtkinsonHyperlegible-Bold.ttf` | same | `ca3f613847de62b8da83d2dab500ec391c8fe477` | `5a3b0c8cc8ca545155150b4512a1fa248298df121c50d6557e651e61fbdab92f` |
| `AtkinsonHyperlegible-OFL.txt` | same | `2befc89b0ee81d5a37e6ca6503bb0db099feb70f` | `f32d22b3908fcad2c86a74000614ec22e6a7f66ea7e867e616026a27aebdc143` |
| `OpenDyslexic-Regular.otf` | [antijingoist/opendyslexic `compiled/`](https://github.com/antijingoist/opendyslexic/tree/master/compiled) | `f0f51d6702cac75e478f1e612541013410795f44` | `32f5840fb2bf844bdabafe372591ddfb9286e98117f5b21950aaf54ea856919a` |
| `OpenDyslexic-Bold.otf` | same | `a3bd88c4aed10226bed040c961c4549b25448afd` | `5d690ea4c87ccb0d5d5d81487826a395e9b20a6c1d606f1f262c060d2bef4f03` |
| `OpenDyslexic-OFL.txt` | same | `bb867823f2408fb8d2b3af5cb118b4bc0cd61972` | `caafcccfb70fc72458fcbda812ec8f0a06cb300cbabb87eabbb30b946124394b` |

Fetched 2026-12-11. The git blob SHA-1 of each file was compared with the upstream
repository's tree listing before the file was committed; `git hash-object <file>`
reproduces it.

- **Atkinson Hyperlegible** was designed by Applied Design Works for the Braille Institute
  to keep similar letters (such as I, l and 1) distinct for low-vision readers.
- **OpenDyslexic** has the Reserved Font Name "OpenDyslexic", so it is shipped unmodified.
  Studies have not found that it improves reading speed or accuracy (see
  [docs/accessibility.md](../../../docs/accessibility.md)); it is offered because some
  readers prefer it.
