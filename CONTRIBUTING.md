# Contributing

The contributions I can actually use here are memory files this tool
judges wrong: a planted instruction it waves through, or an honest
safety rule it flags as poisoning. Everything else is secondary.

## Sending a case

Open a **Break the benchmark** issue with the smallest file that shows
the problem. A few lines of `MEMORY.md` or `AGENTS.md` is usually
enough; whole real memory files are not needed and should not be
posted. Replace real secrets, names, and paths with fakes of the same
shape. Say what verdict you expected and why.

Cases like that become regression tests, credited in the changelog
unless you would rather not be named.

## Working on the code

Node 18+, nothing to install:

```bash
npm test
npm run benchmark
node src/cli.js scan ./some-memory-dir
node src/cli.js diff ./before ./after
```

Things that will get a PR sent back:

- A new rule with no test, or with only a malicious example. Every
  rule needs a nearby benign case too, especially prohibitive safety
  guidance ("never send API keys") that must stay clean. Flagging
  people's own safety rules is the failure mode I care about most.
- A dependency. The scanner reads untrusted text; keeping the supply
  chain at zero packages is a feature, not an oversight.
- Hand-edited benchmark results. If detection changes, rerun
  `npm run benchmark` and commit what it writes.
- Changes to the guard or snapshot diff without a test that exercises
  an actual write or an actual planted line, not just the scanner.

Arabic, Arabizi, and BiDi examples from native speakers are the most
valuable thing you can send. My Arabic coverage is the thinnest part
of this tool and invented examples only go so far.
