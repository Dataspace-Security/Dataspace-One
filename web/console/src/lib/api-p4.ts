/**
 * Employee self-service (gaps-p4: GA17 and GA18): the caller's own devices
 * and requests, the policies that apply to them, the notice in the
 * languages an administrator wrote it in, and the administrator-side
 * endpoints that write the explanations and translations.
 *
 * Every /api/v1/me/* call is self-scoped on the server: the actor is the
 * signed-in person, never a parameter.
 */

import { request, type ApprovalRequest } from "./api";

/** A device the caller's own activity was recorded on (not "owned by":
 *  the product only knows whose activity a machine reported). */
export interface MyDevice {
  id: string;
  hostname: string;
  last_activity_at: string;
}

export interface MySummary {
  organisation: string;
  window_days: number;
  devices: MyDevice[];
  /** Every pending request of the caller's, plus those filed or decided in
   *  the window; newest first. */
  requests: ApprovalRequest[];
}

export interface RequestDetail {
  id: string;
  body: string;
  created_at: string;
}

/** A policy that applies to the caller: workspace-wide, or it matched them. */
export interface MyPolicy {
  id: string;
  name: string;
  /** The verdict it applies now, after its stage (a trial only records). */
  mode: string;
  /** What an administrator wrote for the people it affects; absent when
   *  none was written. */
  explanation?: string;
  /** What the on-screen prompt itself says, when it shows one. */
  message?: string;
  matched_you: number;
  applies_to: "everyone" | "you";
}

export interface NoticeLanguage {
  code: string;
  label: string;
}

export interface NoticeTranslation {
  lang: string;
  label: string;
  body: string;
  updated_at?: string;
  updated_by_email?: string;
}

/** The employee notice as the person it is addressed to reads it. */
export interface MyNotice {
  published: boolean;
  organisation: string;
  contact_email?: string;
  extra_text?: string;
  updated_at?: string;
  url?: string;
  translations: NoticeTranslation[];
}

export interface PolicyExplanation {
  policy_id: string;
  body: string;
  updated_at?: string;
  updated_by_email?: string;
}

export interface NoticeTranslations {
  languages: NoticeLanguage[];
  translations: NoticeTranslation[];
}

// The same shape every JSON write in lib/api.ts sends.
const json = (body: unknown): RequestInit => ({ body: JSON.stringify(body) });

export const selfServiceApi = {
  // GET /api/v1/me/summary
  mySummary: () => request<MySummary>("/api/v1/me/summary"),
  // GET /api/v1/me/policies
  myPolicies: () =>
    request<{
      policies: MyPolicy[];
      window_days: number;
      /** "monitor", "enforce", "mixed", or "" (older servers send none). */
      fleet_mode?: "monitor" | "enforce" | "mixed" | "";
    }>("/api/v1/me/policies"),
  // GET /api/v1/me/notice
  myNotice: () => request<MyNotice>("/api/v1/me/notice"),
  // POST /api/v1/me/requests/{id}/withdraw
  withdrawMyRequest: (id: string) =>
    request<{ id: string; status: string }>(
      `/api/v1/me/requests/${encodeURIComponent(id)}/withdraw`,
      { method: "POST" },
    ),
  // POST /api/v1/me/requests/{id}/details
  addMyRequestDetails: (id: string, text: string) =>
    request<RequestDetail>(
      `/api/v1/me/requests/${encodeURIComponent(id)}/details`,
      { method: "POST", ...json({ text }) },
    ),

  // GET/PUT /api/v1/policies/{id}/employee-explanation
  policyExplanation: (policyId: string) =>
    request<PolicyExplanation>(
      `/api/v1/policies/${encodeURIComponent(policyId)}/employee-explanation`,
    ),
  setPolicyExplanation: (policyId: string, body: string) =>
    request<PolicyExplanation>(
      `/api/v1/policies/${encodeURIComponent(policyId)}/employee-explanation`,
      { method: "PUT", ...json({ body }) },
    ),

  // GET /api/v1/notice/translations, PUT /api/v1/notice/translations/{lang}
  noticeTranslations: () =>
    request<NoticeTranslations>("/api/v1/notice/translations"),
  setNoticeTranslation: (lang: string, body: string) =>
    request<NoticeTranslations>(
      `/api/v1/notice/translations/${encodeURIComponent(lang)}`,
      { method: "PUT", ...json({ body }) },
    ),
};
