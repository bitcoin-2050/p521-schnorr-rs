# The vectors of the draft

libp521 publishes signatures with its draft. The repository has no license, so its files are not copied here: you download them yourself, and the tests read them where they are.

```sh
tests/draft_vectors/fetch.sh /tmp/draft-vectors
P521_DRAFT_VECTORS=/tmp/draft-vectors cargo test --test draft_vectors -- --ignored
```

They come from `testdata/masked521/` at commit [`88cba290`](https://github.com/Roasbeef/libp521/tree/88cba2909059b9b554085a8a4d6020663c1f728e/testdata/masked521), draft 6. The script knows the SHA-256 of each file and refuses any other.
