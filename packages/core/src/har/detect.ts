/** Cheap check for HAR JSON (a browser network capture) without parsing all of it. */
export function looksLikeHar(content: string): boolean {
  const head = content.slice(0, 4096).replace(/^﻿/, "");
  if (!/^\s*\{/.test(head)) return false;
  return /^\s*\{\s*"log"\s*:/.test(head) || (/"log"\s*:\s*\{/.test(head) && /"entries"\s*:/.test(content.slice(0, 1_000_000)));
}
