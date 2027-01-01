// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

/**
 * Pure, DOM-free view model for an opened Arxiph Send.
 *
 * Turns the decrypted bundle into what a person reads: a title, a kind, plain-language facts
 * (sender, expiry, view-only snapshot) and a body per Send kind. Nothing here ever surfaces
 * table names, column names, ids, locators, schema versions or raw JSON; unknown or newer
 * payloads become an "update needed" body instead of a dump.
 */

import type { OpenedSendBundle, OpenedSendEntryMeta, SendPayloadView } from "./portal.ts";

/** Payload schema versions this page knows how to show. */
export const SUPPORTED_SEND_SCHEMA_VERSION = 1;

export interface SendFieldView {
  readonly id: string;
  readonly label: string;
  readonly value: string;
  /** Concealed until the reader chooses Reveal. */
  readonly concealed: boolean;
  /** Multi-line text shown in a readable block rather than a single line. */
  readonly multiline: boolean;
}

export interface SendFileView {
  readonly name: string;
  readonly sizeLabel: string | null;
  readonly typeLabel: string | null;
  /** Bundle entry path used to download the verified bytes. */
  readonly entryPath: string | null;
  readonly mime: string;
}

export type SendBodyView =
  | { readonly type: "text"; readonly field: SendFieldView }
  | { readonly type: "credential"; readonly fields: readonly SendFieldView[] }
  | { readonly type: "file"; readonly file: SendFileView; readonly fields: readonly SendFieldView[] }
  | { readonly type: "update_needed"; readonly title: string; readonly message: string }
  | { readonly type: "empty"; readonly message: string };

export interface SendView {
  readonly title: string;
  readonly kindLabel: string;
  /** Plain-language sender line, or `null` when the page has nothing truthful to say. */
  readonly senderLine: string | null;
  readonly expiryLine: string | null;
  readonly snapshotLine: string;
  readonly body: SendBodyView;
}

export interface FormatOptions {
  readonly nowMs: number;
  readonly locale?: string | undefined;
  readonly timeZone?: string | undefined;
}

const KIND_LABELS: Readonly<Record<string, string>> = {
  text: "Text",
  credential: "Login",
  file: "File",
};

/** Human file size: `512 bytes`, `4.2 KB`, `3.1 MB`, `1.2 GB` (decimal units). */
export function formatFileSize(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) {
    return "";
  }
  if (bytes < 1000) {
    return bytes === 1 ? "1 byte" : `${Math.trunc(bytes)} bytes`;
  }
  const units = ["KB", "MB", "GB", "TB"];
  let value = bytes / 1000;
  let unit = 0;
  while (value >= 1000 && unit < units.length - 1) {
    value /= 1000;
    unit += 1;
  }
  const rounded = value >= 100 ? Math.round(value).toString() : value.toFixed(1).replace(/\.0$/, "");
  return `${rounded} ${units[unit]}`;
}

/** Friendly file type from a MIME type (`PDF document`, `PNG image`), or `null`. */
export function describeFileType(mime: string | undefined, fileName: string): string | null {
  const m = (mime ?? "").toLowerCase().split(";")[0]?.trim() ?? "";
  const known: Readonly<Record<string, string>> = {
    "application/pdf": "PDF document",
    "application/zip": "ZIP archive",
    "text/plain": "Text file",
    "text/csv": "Spreadsheet (CSV)",
    "application/json": "Data file",
  };
  if (known[m]) {
    return known[m] ?? null;
  }
  const [top, sub] = m.split("/");
  if (top === "image" && sub) {
    return `${sub.replace(/^svg\+xml$/, "svg").toUpperCase()} image`;
  }
  if (top === "video") return "Video";
  if (top === "audio") return "Audio";
  const ext = /\.([A-Za-z0-9]{1,8})$/.exec(fileName)?.[1];
  return ext ? `${ext.toUpperCase()} file` : null;
}

function relativeWhen(deltaMs: number): string {
  const minutes = Math.round(deltaMs / 60_000);
  if (minutes < 1) return "in less than a minute";
  if (minutes < 60) return minutes === 1 ? "in 1 minute" : `in ${minutes} minutes`;
  const hours = Math.round(minutes / 60);
  if (hours < 24) return hours === 1 ? "in 1 hour" : `in ${hours} hours`;
  const days = Math.round(hours / 24);
  return days === 1 ? "in 1 day" : `in ${days} days`;
}

/** `Expires 8 Jan 2027, 09:00 (in 7 days)`, `Expired`, or `null` for no expiry. */
export function formatExpiry(expiresAtMs: number | null | undefined, opts: FormatOptions): string | null {
  if (expiresAtMs === null || expiresAtMs === undefined || expiresAtMs <= 0) {
    return null;
  }
  if (expiresAtMs <= opts.nowMs) {
    return "Expired";
  }
  const when = new Intl.DateTimeFormat(opts.locale, {
    dateStyle: "medium",
    timeStyle: "short",
    ...(opts.timeZone ? { timeZone: opts.timeZone } : {}),
  }).format(new Date(expiresAtMs));
  return `Stops working ${when} (${relativeWhen(expiresAtMs - opts.nowMs)})`;
}

function field(
  id: string,
  label: string,
  value: string | undefined,
  concealed: boolean,
  multiline: boolean,
): SendFieldView | null {
  if (value === undefined || value.length === 0) {
    return null;
  }
  return { id, label, value, concealed, multiline };
}

function present<T>(items: ReadonlyArray<T | null>): T[] {
  return items.filter((item): item is T => item !== null);
}

function fileFromPayload(payload: SendPayloadView, entries: readonly OpenedSendEntryMeta[]): SendFileView {
  const entryPath = payload.attachment_path ?? null;
  const entry = entries.find((e) => e.path === entryPath);
  const name = payload.file_name?.trim() || entry?.path.split("/").pop() || "Attachment";
  const mime = payload.file_mime ?? entry?.mime ?? "application/octet-stream";
  const size = payload.file_size_bytes ?? entry?.size;
  return {
    name,
    sizeLabel: size !== undefined ? formatFileSize(size) : null,
    typeLabel: describeFileType(mime, name),
    entryPath,
    mime,
  };
}

function updateNeeded(): SendBodyView {
  return {
    type: "update_needed",
    title: "This Send needs a newer page",
    message:
      "It was made with a newer version of Arxiph than this page understands. Reload the page in a minute, or ask the sender to open it in the Arxiph app.",
  };
}

function bodyFromPayload(payload: SendPayloadView, entries: readonly OpenedSendEntryMeta[]): SendBodyView {
  if (payload.schema_version !== SUPPORTED_SEND_SCHEMA_VERSION) {
    return updateNeeded();
  }
  switch (payload.kind) {
    case "text": {
      const text = field("text", "Message", payload.text, false, true);
      return text ? { type: "text", field: text } : { type: "empty", message: "This Send is empty." };
    }
    case "credential": {
      const fields = present([
        field("username", "Username", payload.username, false, false),
        field("password", "Password", payload.password, true, false),
        field("notes", "Notes", payload.notes, false, true),
      ]);
      return fields.length > 0
        ? { type: "credential", fields }
        : { type: "empty", message: "This Send is empty." };
    }
    case "file":
      return {
        type: "file",
        file: fileFromPayload(payload, entries),
        fields: present([field("notes", "Notes", payload.notes, false, true)]),
      };
    default:
      return updateNeeded();
  }
}

/** Body for a bundle that carries a plain file instead of an Arxiph Send payload. */
function bodyFromEntries(bundle: OpenedSendBundle): SendBodyView {
  const entry = bundle.entries[0];
  if (bundle.kind === "file" && entry) {
    const name = entry.path.split("/").pop() || "Attachment";
    return {
      type: "file",
      file: {
        name,
        sizeLabel: formatFileSize(entry.size),
        typeLabel: describeFileType(entry.mime, name),
        entryPath: entry.path,
        mime: entry.mime || "application/octet-stream",
      },
      fields: [],
    };
  }
  return updateNeeded();
}

/** Build the reader-facing view of an opened Send. */
export function buildSendView(bundle: OpenedSendBundle, opts: FormatOptions): SendView {
  const payload = bundle.send_payload;
  const body = payload ? bodyFromPayload(payload, bundle.entries) : bodyFromEntries(bundle);
  const kindLabel =
    body.type === "update_needed" ? "Send" : (KIND_LABELS[payload?.kind ?? "file"] ?? "Send");
  const title = bundle.title?.trim() || `${kindLabel} shared with you`;
  return {
    title,
    kindLabel,
    senderLine: payload?.hide_sender ? "The sender chose not to show their name." : null,
    expiryLine: formatExpiry(bundle.expires_at_ms, opts),
    snapshotLine:
      "View only. This is a copy made when the Send was created; later changes by the sender won't appear here.",
    body,
  };
}
