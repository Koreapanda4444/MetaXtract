# Mail corpus provenance

Only test fixture data is retained from these projects; no parser implementation
or runtime dependency is incorporated. Each unchanged input in
`../corpus/native-msg-mbox.json` records its source URL, commit, Git blob ID and
SHA-256. Independently generated boundary fixtures have no upstream identity.

- Apache POI, `test-data/hsmf/`, commit
  `2e87c6f045a251a5687016b3d1726ff55996195b`:
  `simple_test_msg.msg`, `example_received_unicode.msg`,
  `attachment_msg_pdf.msg`, `msgClassContact.msg`.
  Original `legal/LICENSE` and `legal/NOTICE` are retained as `poi-LICENSE.txt`
  and `poi-NOTICE.txt`. Apache-2.0 permits redistribution with those notices.
  Independent expected strings/classifications are supported by upstream
  `TestSimpleFileRead.java`, `TestFileWithAttachmentsRead.java` and
  `TestExtractEmbeddedMSG.java` at the same revision; no implementation code is copied.
- Apache James Mime4j, `mbox/src/test/resources/test-1/mbox.rlug`, commit
  `55cad31f9d280f82c22c1f61d818f3cd79f096c3`: unchanged five-message 2003
  RLUG archive. Original `LICENSE` and `NOTICE` are retained as
  `mime4j-LICENSE.txt` and `mime4j-NOTICE.txt` (Apache-2.0).
  Upstream `mbox.rlug-0` through `mbox.rlug-4` retain individual expected messages.
  Python's independently implemented `mailbox.mbox` confirms five boundaries and
  the five subjects. Explicit `email.mboxrd` selection in this corpus is an
  interpretation choice, not a claim to identify the historical writer variant.

The original legal documents include notices for upstream software components;
these are preserved unmodified and do not make those components product dependencies.
