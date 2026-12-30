---
title: Fortress
emoji: 🏰
colorFrom: yellow
colorTo: gray
thumbnail: https://huggingface.co/spaces/gantrly/fortress-xs/resolve/main/thumbnail.png
sdk: static
app_file: index.html
pinned: false
license: apache-2.0
models:
  - gantrly/fortress-xs
  - gantrly/fortress-base
tags:
  - prompt-injection
  - llm-security
  - guardrails
  - onnxruntime-web
  - in-browser
short_description: Prompt-injection classifiers that run in your browser
---

# Fortress demo

Type a prompt, or paste a document, email or tool output, and see both scores of
[Fortress-XS](https://huggingface.co/gantrly/fortress-xs) or
[Fortress-Base](https://huggingface.co/gantrly/fortress-base):
- **attack:** prompt injection or a jailbreak;
- **harmful:** a request for harmful content.

Both run **in your browser**, with onnxruntime-web: your text never leaves the page. They are
the same INT8 ONNX files [Mobius Guard](https://github.com/gantrly/mobius-guard) uses, at the
commits it pins. Each downloads once and is cached:
- **Fortress-XS** (81 MB, version 2.0.0), the default, loads first.
- **Fortress-Base** (308 MB) loads when you pick it. It catches more injections inside
  documents and in disguise, and blocks fewer harmless documents.

Tell the model whether the text is a user's message or a document: it reads the text with
that role and uses that role's threshold, as the proxy does.

Thresholds are the models' own, each set so that 1% of ordinary user messages go over it;
each document threshold is set on harmless documents. Inputs longer than 512
tokens are cut, as in the models.
