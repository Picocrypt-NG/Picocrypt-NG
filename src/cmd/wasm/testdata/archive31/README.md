# PCV3 3.1 manifest archives

These are synthetic Standard Normal and D1 volumes written with the native
CLI. Both contain `tree/file.txt` with the line `Public manifest archive fixture.`
and an empty `tree/empty` directory. The password is
`public manifest archive fixture` and the comment is
`Transport compatibility fixture`. Native strict extraction verified both
registries, restored the empty directory and reported a destination readback
match. The JS bridge uses these valid archives to check its refusal and the
absence of plaintext and comments, including in Force.
