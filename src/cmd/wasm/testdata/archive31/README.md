# PCV3 3.1 manifest archives

These are synthetic Standard Normal and D1 volumes written with the native
CLI. Both contain `tree/file.txt` with the line `Public manifest archive fixture.`
and an empty `tree/empty` directory. The password is
`public manifest archive fixture` and the comment is
`Transport compatibility fixture`. Native strict extraction verified both
registries, restored the empty directory and reported a destination readback
match. Native save returned the same inner ZIP from both:
`9aa5ba1aec9f8b49db71664fc1a9393f8ba3d501c5e91b15028ad2595986996b`
(SHA-256). The JS/WASM regression checks that exact ZIP on ordinary reads and
requires code-only results for final-tag damage, Recovery and Force.
