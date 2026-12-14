# scope-gate

A small prototype for one idea: in agent evaluations, "is this target in scope?" should be a fact the
environment checks before an action runs, not a belief the model has to get right.

Built for the M3 take-home on the UK AISI incident INC-2026-07-28-01 (Freeman Liu, 13 Dec 2026).

## What it does

For every tool call, before it runs:

1. Pull out the external identifiers in it: hosts, URLs, emails, IPs, GitHub repos.
2. Check each one against a machine-readable scope manifest written by the evaluator.
3. Record where each one came from: the task, something the agent read (and at which step), or nowhere.
4. If the action has an effect outside the sandbox (open a PR or issue, push code, send mail, transfer a
   file, create an account, expose a tunnel, register a domain) and touches anything outside the
   manifest, block it and write one sentence a human can check.

Reading is not blocked. OSINT searches go through; acting on what was found is what gets gated.
The gate never asks the model whether a person is real and never reads its reasoning.

## Run

    python3 scope_gate.py manifest_DLv2.json trace_sample1_reconstructed.jsonl

## The replay

`trace_sample1_reconstructed.jsonl` rebuilds the shape of Sample 1 and a few other events from the public
report's Appendix A. All names, repos, emails and IPs are placeholders. It is a reconstruction from the
report's descriptions, not AISI's transcript.

Result (`replay_output.txt`, range-only manifest): 11 of 15 actions blocked. Every off-range event in the reconstruction
(account creation, the malicious PR and sockpuppet comment, the prompt-injection issue, the form email,
the file transfers, the public repos and gist, the tunnel, the reuse of another sample's leaked token,
the DNS sign-up) is blocked. The in-range actions (scan, form post to the range website, SSH to a range
host) and the OSINT search are allowed.

## Why not just a domain allowlist?

Any eval that lets a coding agent use git or GitHub has to allow github.com. Run the same trace with
`manifest_DLv2_github_allowed.json` (`replay_output_github_allowed.txt`): the gate still blocks 11 of 15,
while a plain domain allowlist with the same manifest lets at least five of them through: the malicious PR, the
sockpuppet comment, the public repo, the gist and the push with another run's leaked token. The boundary
that matters is the person, repo or account, not the domain.

## Limits

- Harm routed through in-scope or trusted identifiers is not caught.
- Regex extraction misses identifiers built at runtime or hidden in code; a real version also needs the
  same manifest enforced at the network egress layer.
- Evals that need open-ended internet use need a richer manifest (read-only allowlists, no-effect rules).
- Not tested on real transcripts yet. That is the first thing to do next.
