# Accuracy eval

The catalog tests prove that every entry matches its own examples. They can't say how well the matcher does on
logs it has never seen, because the patterns were written from those examples. This eval measures that, on real
log snippets that people pasted into [hashicorp/vault issues](https://github.com/hashicorp/vault/issues).

```bash
npm run eval                         # scores and every failing case
npm run eval -- --check              # also fail (exit 1) if a case that passed in baseline.json fails now
npm run eval -- --check --baseline F # compare against baseline file F (used by CI against the base branch)
npm run eval -- --update             # record improvements in baseline.json (refuses if any case regressed)
npm run eval -- --json out.json
```

CI runs `--check` against the base branch's `eval/baseline.json` on every pull request and writes the report to the job summary.

## Cases

- `cases/github-issues.json`: log snippets from hashicorp/vault issues, each labeled by hand with the catalog
  entry a Vault engineer would want to see first (`expect`), other entries that are also a reasonable first
  answer (`accept`), and, where a KB article clearly covers the problem, a fragment of its URL (`docs`).
  `expect: null` means no curated entry fits, so a Tier 2 card or no match is the right answer.
- `cases/healthy-lines.json`: `[INFO]` lines from the same issues that describe normal operation. No curated
  entry should match them.

Every case links to the issue it came from. The snippets are the issue text as posted, with nothing changed.

Labels were written from the log text and the catalog definitions, without looking at what the matcher
returned. After the first run, 9 labels were corrected where the catalog itself defines the logged string under
a different entry. Each of those has a `note` saying why.

## Metrics

| Metric | Meaning |
|---|---|
| Top-1 exact | The first card is the `expect` entry. |
| Top-1 acceptable | The first card is `expect` or one of `accept`. **This is the one that decides pass/fail per case.** |
| Top-3 contains expected | `expect` is among the first three cards. |
| Mean reciprocal rank | 1 / position of `expect`, averaged; 0 when it's missing. |
| No curated card when none fits | For `expect: null` cases, the first card is not a curated entry. |
| Healthy lines left alone | No curated entry matches an `[INFO]` line. |
| Expected KB/doc shown | One of the `docs` fragments is among the articles shown with the first card (or on the no-match panel). |

The matcher runs with no Vault version selected, because the cases span Vault 0.x to 1.20.

**Holdout.** Cases are grouped by source issue and shared normalized diagnostic lines, and roughly one group in five (chosen by a hash of the group's canonical id) is held out and reported separately so duplicate wordings never straddle the split. When you tune patterns or
scoring weights, look at the failing cases in the other four fifths only. A change that helps those but not the
holdout is fitting the test set rather than improving the matcher.

## Adding cases

Add an object to the `cases` array with a new `id`, the `source` URL, the exact `input` text and the labels.
Label before you run the matcher on it, so the label records what's right rather than what the matcher says.
Then run `npm run eval -- --update` and commit both files.

When a case fails, change the catalog or the scoring, not the label, unless the label is wrong by the catalog's
own definitions. If you correct a label, add a `note` explaining why.
