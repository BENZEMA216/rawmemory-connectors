---
title: Acme Engine Architecture Proposal
project: acme-engine
stage: published
tags:
  - architecture
  - decision
---

# Acme Engine Architecture Proposal

We adopt append-only event storage with deterministic SHA-256 content hashes for all local work artifacts.

==Key decision: separate passive downloads from authored proposals and exported deliverables.==

See [[Q3 Roadmap]] and [[Storage Benchmarks]] for supporting metrics.
