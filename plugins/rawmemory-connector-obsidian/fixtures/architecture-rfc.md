---
title: Architecture RFC — Open Plugin Protocol
tags:
  - architecture
  - plugins
aliases:
  - Plugin Protocol RFC
---

# Architecture RFC — Open Plugin Protocol

All third-party data sources should connect via localhost HTTP `POST /api/v2/events/batch` rather than coupling into the core workbench.

See also [[Conformance Checklist]] and [[Privacy Model]]. #engineering #local-first
