/*
 * raven_client.h - the Raven desktop engine (node/crates/raven-client).
 *
 * One function, JSON in and out (desktop/api/API.md, contract v1):
 *
 *   request:  {"v": 1, "op": "<operation>", "args": { ... }}
 *   response: {"v": 1, "ok": true,  "result": { ... }}
 *             {"v": 1, "ok": false, "error": {"code", "message", "detail"}}
 *
 * - raven_call never returns NULL. A NULL or non-UTF-8 request is answered
 *   with the error BAD_REQUEST; a failure inside the engine with INTERNAL.
 * - Every string raven_call (or raven_watch_probe) returns must be passed
 *   to raven_free exactly once, and to nothing else (it is allocated by the
 *   engine).
 * - Thread-safe. raven_call may block (node.start can take a few seconds):
 *   call it off the UI thread. events.poll never blocks.
 * - Secrets never cross this boundary, and display text is sanitised.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef RAVEN_CLIENT_H
#define RAVEN_CLIENT_H

#ifdef __cplusplus
extern "C" {
#endif

/* One request envelope (NUL-terminated UTF-8 JSON) in; one response
 * envelope out. Never NULL. Free the result with raven_free. */
char *raven_call(const char *request_json);

/* Frees a string returned by raven_call or raven_watch_probe. NULL is
 * ignored. */
void raven_free(char *response);

/* Lab builds only (debug builds with Tor in process): the Tor helper alone
 * in the calling process, for the iPhone app's tunnel extension to measure
 * Tor there (docs/IOS.md, section 8.1). It opens no profile and starts no
 * node. One JSON object in:
 *
 *   {"op": "start", "state_dir": "<absolute path>", "check_every_s": 300}
 *   {"op": "status"}
 *   {"op": "stop"}
 *
 * and one out: counts, times and fixed words (never an address), or
 * {"error": "<what>"}. Every other build answers
 * {"error": "not in this build"}. Never NULL. Free the result with
 * raven_free. */
char *raven_watch_probe(const char *request_json);

/* Keep watch (docs/IOS.md, section 8.2): one step of a profile's move into
 * the app group's folder, or of its way back ("back": a finished move taken
 * back), at the app's launch and before its first raven_call (afterwards it
 * is refused). A way back ends at the stage "back-moved": the profile may
 * then be opened in its old place, and "back" is run once more at a LATER
 * launch, before the profile is opened: it looks at the keys again, removes
 * what is left in the group's folder and says "before" (or "back-moved"
 * once more while that cannot be removed; an error at "back-moved": open
 * nothing). Run at "before" it looks at the keys and removes what a move
 * that stopped left in the group's folder. A caller never runs it in a
 * loop. "look", at a launch that finds the profile in the group's folder
 * and before it is opened: where the shared keychain group lost the
 * profile's identity key or its history key (a phone that lost its power
 * just after a move), they are copied there again from the app's own group
 * (and every other key too while the moved profile was never used);
 * nothing else changes. "finish" looks first as well, and a run of it that
 * had to copy a key removes nothing: it then says the stage it found, not
 * "finished". One JSON object in:
 *
 *   {"step": "state" | "move" | "finish" | "undo" | "back" | "look",
 *    "from": "<the profile in the app's container>",
 *    "to": "<the same place below the app group's folder>",
 *    "group": "<the app group's name>"}
 *
 * and the envelope of the op profile.move out (the stage and counts; an
 * error names no folder, group or key). Builds for iOS only; move also
 * needs Keep watch's gate open (shut in release builds since 2026-11-29; a
 * debug build has it open unless RAVEN_LAB_KEEP_WATCH=0): while it is shut
 * move answers NOT_AVAILABLE_YET with KEEP_WATCH_HOLD, and state, finish,
 * undo, back and look still run; every other build answers
 * NOT_AVAILABLE_YET. Never
 * NULL. Free the result with raven_free. */
char *raven_profile_move(const char *request_json);

#ifdef __cplusplus
}
#endif

#endif /* RAVEN_CLIENT_H */
