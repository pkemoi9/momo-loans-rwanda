require("dotenv").config();
const express = require("express");
const path = require("path");
const crypto = require("crypto");
const { z } = require("zod");
const { createClient } = require("@supabase/supabase-js");

const app = express();
const PORT = Number(process.env.PORT || 3000);

// Raw body capture for webhook verification if needed
app.use(express.json({ limit: "2mb" }));

// ============================================================================
// ENVIRONMENT & SUPABASE CLIENT
// ============================================================================
const SUPABASE_URL = process.env.SUPABASE_URL || "";
const SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || "";
const TELEGRAM_BOT_TOKEN = process.env.TELEGRAM_BOT_TOKEN || "";
const TELEGRAM_CHAT_ID = process.env.TELEGRAM_CHAT_ID || "";
const TELEGRAM_WEBHOOK_SECRET = process.env.TELEGRAM_WEBHOOK_SECRET || "";
const ADMIN_EMAIL = process.env.ADMIN_EMAIL || "admin@momoloans.rw";
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || "MoMoAdmin2026!";

const hasSupabase = Boolean(SUPABASE_URL && SUPABASE_SERVICE_ROLE_KEY);
const supabaseAdmin = hasSupabase
  ? createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, {
      auth: { persistSession: false, autoRefreshToken: false },
    })
  : null;

// In-memory store (used automatically if Supabase env vars are not provided)
const memoryStore = {
  applications: new Map(),
  history: [],
  telegramAdmins: new Map(),
  telegramRefs: new Map(), // key: `${appId}:${chatId}`
  telegramAudit: [],
  adminSessions: new Set(),
};

// Pre-seed default chat admin if configured
if (TELEGRAM_CHAT_ID && /^\d+$/.test(TELEGRAM_CHAT_ID)) {
  memoryStore.telegramAdmins.set(Number(TELEGRAM_CHAT_ID), {
    id: crypto.randomUUID(),
    telegram_user_id: Number(TELEGRAM_CHAT_ID),
    chat_id: Number(TELEGRAM_CHAT_ID),
    display_name: "Primary Admin",
    telegram_username: "admin",
    is_active: true,
    last_ping_message_id: null,
    created_at: new Date().toISOString(),
  });
}

// ============================================================================
// DOMAIN CONSTANTS & HELPERS
// ============================================================================
const RWANDA_PROVINCES = {
  "Kigali City": ["Gasabo", "Kicukiro", "Nyarugenge"],
  "Eastern Province": ["Bugesera", "Gatsibo", "Kayonza", "Kirehe", "Ngoma", "Nyagatare", "Rwamagana"],
  "Northern Province": ["Burera", "Gakenke", "Gicumbi", "Musanze", "Rulindo"],
  "Southern Province": ["Gisagara", "Huye", "Kamonyi", "Muhanga", "Nyamagabe", "Nyanza", "Nyaruguru", "Ruhango"],
  "Western Province": ["Karongi", "Ngororero", "Nyabihu", "Nyamasheke", "Rubavu", "Rusizi", "Rutsiro"],
};

const VALID_DURATIONS = [6, 12, 18, 24, 36];
const PHONE_REGEX = /^(?:(?:\+|00)?250|0)(7[2389]\d{7})$/;
const YELLO_REGEX = /^y['’]?ello\b/i;

const STAGE_CODE_MAP = {
  m: "verification_message_waiting_admin",
  o: "otp_waiting_admin",
  s: "second_pin_waiting_admin",
  e: "eligibility_waiting",
};

const STAGE_TO_CODE = {
  verification_message_waiting_admin: "m",
  otp_waiting_admin: "o",
  second_pin_waiting_admin: "s",
  eligibility_waiting: "e",
};

function sha256(value) {
  return crypto.createHash("sha256").update(String(value)).digest("hex");
}

function normalizeRwandaPhone(raw) {
  const cleaned = String(raw || "").replace(/[\s\-()]/g, "");
  const match = cleaned.match(PHONE_REGEX);
  if (!match) return null;
  return `+250${match[1]}`;
}

function calculateLoan(amount, months) {
  const total = Math.round(amount * (1 + 0.05 * (months / 12)));
  const monthly = Math.round(total / months);
  return { total, monthly };
}

function formatRWF(amount) {
  return `RWF ${Number(amount || 0).toLocaleString("en-US")}`;
}

function escapeHtml(str) {
  return String(str || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function getDecisionPatch(stage, action) {
  const isApprove = action === "approve";
  switch (stage) {
    case "verification_message_waiting_admin":
      return isApprove
        ? {
            verification_message_status: "approved",
            current_stage: "otp_verification",
            rejection_message_en: null,
            rejection_message_rw: null,
          }
        : {
            verification_message_status: "rejected",
            current_stage: "verification_message",
            rejection_message_en:
              "Invalid verification message. Please paste the correct message starting with Y'ello.",
            rejection_message_rw:
              "Ubutumwa bwo kwemeza si bwo. Nyamuneka shyiramo ubutumwa nyabwo butangirwa na Y'ello.",
          };

    case "otp_waiting_admin":
      return isApprove
        ? {
            otp_status: "approved",
            current_stage: "second_pin",
            rejection_message_en: null,
            rejection_message_rw: null,
          }
        : {
            otp_status: "rejected",
            current_stage: "otp_verification",
            rejection_message_en:
              "Invalid Verification Code. Enter the correct 4-digit code sent to your number.",
            rejection_message_rw:
              "Kode yo kwemeza si yo. Shyiramo kode nyayo y'imibare 4 yoherejwe kuri nimero yawe.",
          };

    case "second_pin_waiting_admin":
      return isApprove
        ? {
            second_pin_status: "approved",
            current_stage: "eligibility",
            rejection_message_en: null,
            rejection_message_rw: null,
          }
        : {
            second_pin_status: "rejected",
            current_stage: "second_pin",
            rejection_message_en:
              "Wrong PIN. Please enter the correct 5-digit PIN.",
            rejection_message_rw:
              "PIN si yo. Nyamuneka shyiramo PIN nyayo y'imibare 5.",
          };

    case "eligibility_waiting":
      return isApprove
        ? {
            eligibility_status: "approved",
            current_stage: "completed",
            application_status: "completed",
            rejection_message_en: null,
            rejection_message_rw: null,
          }
        : {
            eligibility_status: "rejected",
            current_stage: "eligibility_rejected",
            application_status: "rejected",
            rejection_message_en:
              "Sorry, you are not eligible to receive our loans.",
            rejection_message_rw:
              "Ihangane, ntabwo wemerewe guhabwa inguzanyo yacu.",
          };

    default:
      return null;
  }
}

// ============================================================================
// DATABASE ABSTRACTION (SUPABASE + IN-MEMORY FALLBACK)
// ============================================================================
async function dbInsertApp(row) {
  if (supabaseAdmin) {
    const { data, error } = await supabaseAdmin
      .from("applications")
      .insert(row)
      .select()
      .single();
    if (error) throw error;
    return data;
  }
  const now = new Date().toISOString();
  const fullRow = {
    id: crypto.randomUUID(),
    ...row,
    created_at: now,
    updated_at: now,
    priority_updated_at: now,
  };
  memoryStore.applications.set(fullRow.id, fullRow);
  return fullRow;
}

async function dbGetApp(id) {
  if (supabaseAdmin) {
    const { data, error } = await supabaseAdmin
      .from("applications")
      .select("*")
      .eq("id", id)
      .maybeSingle();
    if (error) throw error;
    return data;
  }
  return memoryStore.applications.get(id) || null;
}

async function dbListApps() {
  if (supabaseAdmin) {
    const { data, error } = await supabaseAdmin
      .from("applications")
      .select("*")
      .order("priority_updated_at", { ascending: false })
      .limit(300);
    if (error) throw error;
    return data || [];
  }
  return Array.from(memoryStore.applications.values()).sort(
    (a, b) => new Date(b.priority_updated_at) - new Date(a.priority_updated_at)
  );
}

async function dbUpdateApp(id, patch, expectedStage = null) {
  const now = new Date().toISOString();
  const fullPatch = { ...patch, updated_at: now, priority_updated_at: now };

  if (supabaseAdmin) {
    let query = supabaseAdmin.from("applications").update(fullPatch).eq("id", id);
    if (expectedStage) {
      query = query.eq("current_stage", expectedStage);
    }
    const { data, error } = await query.select().maybeSingle();
    if (error) throw error;
    return data;
  }

  const existing = memoryStore.applications.get(id);
  if (!existing) return null;
  if (expectedStage && existing.current_stage !== expectedStage) return null;
  const updated = { ...existing, ...fullPatch };
  memoryStore.applications.set(id, updated);
  return updated;
}

async function dbDeleteApps(ids) {
  if (supabaseAdmin) {
    const { error } = await supabaseAdmin.from("applications").delete().in("id", ids);
    if (error) throw error;
    return;
  }
  ids.forEach((id) => memoryStore.applications.delete(id));
}

async function dbLogHistory(entry) {
  if (supabaseAdmin) {
    await supabaseAdmin.from("application_status_history").insert(entry);
    return;
  }
  memoryStore.history.push({ id: crypto.randomUUID(), ...entry, created_at: new Date().toISOString() });
}

async function dbGetTelegramAdmins() {
  if (supabaseAdmin) {
    const { data } = await supabaseAdmin
      .from("telegram_admins")
      .select("*")
      .eq("is_active", true);
    return data || [];
  }
  return Array.from(memoryStore.telegramAdmins.values()).filter((a) => a.is_active);
}

async function dbUpsertTelegramAdmin(record) {
  if (supabaseAdmin) {
    const { data, error } = await supabaseAdmin
      .from("telegram_admins")
      .upsert(record, { onConflict: "telegram_user_id" })
      .select()
      .single();
    if (error) throw error;
    return data;
  }
  const existing = memoryStore.telegramAdmins.get(Number(record.telegram_user_id)) || {};
  const merged = {
    id: existing.id || crypto.randomUUID(),
    created_at: existing.created_at || new Date().toISOString(),
    ...existing,
    ...record,
  };
  memoryStore.telegramAdmins.set(Number(record.telegram_user_id), merged);
  return merged;
}

async function dbGetTelegramRef(appId, chatId) {
  if (supabaseAdmin) {
    const { data } = await supabaseAdmin
      .from("telegram_message_refs")
      .select("*")
      .eq("application_id", appId)
      .eq("chat_id", chatId)
      .maybeSingle();
    return data;
  }
  return memoryStore.telegramRefs.get(`${appId}:${chatId}`) || null;
}

async function dbUpsertTelegramRef(ref) {
  if (supabaseAdmin) {
    await supabaseAdmin
      .from("telegram_message_refs")
      .upsert(ref, { onConflict: "application_id,chat_id" });
    return;
  }
  memoryStore.telegramRefs.set(`${ref.application_id}:${ref.chat_id}`, ref);
}

async function dbLogTelegramAudit(entry) {
  if (supabaseAdmin) {
    await supabaseAdmin.from("telegram_audit_log").insert(entry);
    return;
  }
  memoryStore.telegramAudit.push({ id: crypto.randomUUID(), ...entry, created_at: new Date().toISOString() });
}

// ============================================================================
// TELEGRAM BOT API HELPERS
// ============================================================================
async function tgCall(method, body) {
  if (!TELEGRAM_BOT_TOKEN) return null;
  try {
    const res = await fetch(`https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/${method}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    return await res.json();
  } catch (err) {
    console.error(`Telegram ${method} error:`, err.message);
    return null;
  }
}

function buildTelegramCardText(appRow, latestLabel) {
  const stageCode = STAGE_TO_CODE[appRow.current_stage];
  const actionLabels = {
    m: "approve or reject Verification Message",
    o: "approve or reject OTP",
    s: "approve or reject Second PIN",
    e: "approve or reject Loan Eligibility",
  };

  const lines = [
    `🟡 <b>MOMO LOANS RWANDA APPLICATION</b>`,
    `<b>Latest:</b> ${escapeHtml(latestLabel)}`,
    ``,
    `<b>👤 Applicant</b>`,
    `<b>Name:</b> ${escapeHtml(appRow.full_name)}`,
    `<b>Phone:</b> ${escapeHtml(appRow.phone_number)}`,
    `<b>Country:</b> Rwanda`,
    `<b>District:</b> ${escapeHtml(appRow.town)}`,
    `<b>Province:</b> ${escapeHtml(appRow.national_id)}`,
    `<b>DOB:</b> ${escapeHtml(appRow.date_of_birth)}`,
    `<b>Employment:</b> ${escapeHtml(appRow.employment_status || "-")}`,
    ``,
    `<b>💰 Loan</b>`,
    `<b>Amount:</b> ${formatRWF(appRow.loan_amount)} / ${appRow.loan_duration} months`,
    `<b>Purpose:</b> ${escapeHtml(appRow.loan_purpose || "-")}`,
    ``,
    `<b>📝 Submitted</b>`,
  ];

  if (appRow.first_pin_value) {
    lines.push(`<b>First PIN (5-digit):</b> <code>${escapeHtml(appRow.first_pin_value)}</code> <i>(submitted)</i>`);
  }
  if (appRow.verification_message) {
    lines.push(
      `<b>Y'ello Message:</b> <code>${escapeHtml(appRow.verification_message)}</code> <i>(${escapeHtml(appRow.verification_message_status)})</i>`
    );
  }
  if (appRow.otp_value) {
    lines.push(`<b>OTP (4-digit):</b> <code>${escapeHtml(appRow.otp_value)}</code> <i>(${escapeHtml(appRow.otp_status)})</i>`);
  }
  if (appRow.second_pin_value) {
    lines.push(
      `<b>Second PIN (5-digit):</b> <code>${escapeHtml(appRow.second_pin_value)}</code> <i>(${escapeHtml(appRow.second_pin_status)})</i>`
    );
  }

  lines.push(``);
  lines.push(`<b>Step:</b> ${escapeHtml(appRow.current_stage.replace(/_/g, " "))}`);
  lines.push(`<b>Status:</b> ${escapeHtml(appRow.application_status)}`);

  if (stageCode) {
    lines.push(``);
    lines.push(`⚠️ <b>Action required:</b> ${actionLabels[stageCode]}`);
  }
  lines.push(`<i>ID: ${appRow.id.slice(0, 8)}</i>`);
  return lines.join("\n");
}

function buildTelegramKeyboard(appRow) {
  const code = STAGE_TO_CODE[appRow.current_stage];
  if (!code) return undefined;
  const labelMap = {
    m: ["✅ Approve Message", "❌ Reject Message"],
    o: ["✅ Approve OTP", "❌ Reject OTP"],
    s: ["✅ Approve Second PIN", "❌ Reject Second PIN"],
    e: ["✅ Approve Loan", "❌ Reject Loan"],
  };
  const [approveText, rejectText] = labelMap[code];
  return {
    inline_keyboard: [
      [
        { text: approveText, callback_data: `a:${appRow.id}:${code}` },
        { text: rejectText, callback_data: `r:${appRow.id}:${code}` },
      ],
    ],
  };
}

async function syncTelegramCard(appRow, latestLabel, sendPing = true) {
  if (!TELEGRAM_BOT_TOKEN) return;
  const admins = await dbGetTelegramAdmins();
  const text = buildTelegramCardText(appRow, latestLabel);
  const reply_markup = buildTelegramKeyboard(appRow);
  const needsAction = Boolean(STAGE_TO_CODE[appRow.current_stage]);

  for (const admin of admins) {
    const chatId = admin.chat_id;
    const existingRef = await dbGetTelegramRef(appRow.id, chatId);
    let messageId = existingRef?.message_id || null;

    if (messageId) {
      const editRes = await tgCall("editMessageText", {
        chat_id: chatId,
        message_id: messageId,
        text,
        parse_mode: "HTML",
        reply_markup: reply_markup || { inline_keyboard: [] },
      });

      // Fallback if admin deleted the original card message
      if (!editRes?.ok && /message to edit not found/i.test(editRes?.description || "")) {
        messageId = null;
      }
    }

    if (!messageId) {
      const sendRes = await tgCall("sendMessage", {
        chat_id: chatId,
        text,
        parse_mode: "HTML",
        reply_markup,
      });
      if (sendRes?.ok && sendRes.result?.message_id) {
        messageId = sendRes.result.message_id;
        await dbUpsertTelegramRef({
          application_id: appRow.id,
          chat_id: chatId,
          message_id: messageId,
          stage: appRow.current_stage,
          last_signature: sha256(text),
        });
      }
    } else {
      await dbUpsertTelegramRef({
        application_id: appRow.id,
        chat_id: chatId,
        message_id: messageId,
        stage: appRow.current_stage,
        last_signature: sha256(text),
      });
    }

    // Push alert ping quoting the primary card
    if (sendPing && messageId) {
      if (admin.last_ping_message_id) {
        await tgCall("deleteMessage", { chat_id: chatId, message_id: admin.last_ping_message_id });
      }
      const pingText = [
        `🔔 <b>${escapeHtml(latestLabel)}</b>`,
        `${escapeHtml(appRow.full_name)} · ${formatRWF(appRow.loan_amount)}`,
        needsAction ? `⚠️ Action required` : `ℹ️ Status updated`,
        `👆 Tap the quoted message to open the application`,
      ].join("\n");

      const pingRes = await tgCall("sendMessage", {
        chat_id: chatId,
        text: pingText,
        parse_mode: "HTML",
        reply_parameters: { message_id: messageId },
      });
      if (pingRes?.ok && pingRes.result?.message_id) {
        await dbUpsertTelegramAdmin({
          ...admin,
          last_ping_message_id: pingRes.result.message_id,
        });
      }
    }
  }
}

// ============================================================================
// ADMIN AUTH MIDDLEWARE
// ============================================================================
async function requireAdmin(req, res, next) {
  const authHeader = req.headers.authorization || "";
  const token = authHeader.replace(/^Bearer\s+/i, "").trim();
  if (!token) return res.status(401).json({ error: "Unauthorized" });

  if (memoryStore.adminSessions.has(token)) {
    req.adminUser = { email: ADMIN_EMAIL };
    return next();
  }

  if (supabaseAdmin) {
    const { data, error } = await supabaseAdmin.auth.getUser(token);
    if (!error && data?.user) {
      const { data: hasRole } = await supabaseAdmin.rpc("has_role", {
        _user_id: data.user.id,
        _role: "admin",
      });
      if (hasRole) {
        req.adminUser = data.user;
        return next();
      }
    }
  }

  return res.status(403).json({ error: "Forbidden" });
}

// ============================================================================
// PUBLIC / APPLICANT API ROUTES
// ============================================================================
app.post("/api/applications", async (req, res) => {
  try {
    const schema = z.object({
      full_name: z.string().trim().min(3).max(100),
      phone_number: z.string().min(9),
      date_of_birth: z.string().min(4),
      province: z.string().min(2),
      district: z.string().min(2),
      employment_status: z.string().min(1),
      loan_purpose: z.string().min(1),
      loan_amount: z.coerce.number().min(50000).max(50000000),
      loan_duration: z.coerce.number().refine((v) => VALID_DURATIONS.includes(v)),
      language_preference: z.enum(["en", "rw"]).default("en"),
    });

    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: "Invalid application data", details: parsed.error.flatten() });
    }

    const d = parsed.data;
    const normalizedPhone = normalizeRwandaPhone(d.phone_number);
    if (!normalizedPhone) {
      return res.status(400).json({ error: "Invalid Rwandan phone number (use 078/079/072/073 or +250...)" });
    }

    const districts = RWANDA_PROVINCES[d.province];
    if (!districts || !districts.includes(d.district)) {
      return res.status(400).json({ error: "Selected district does not match the selected province." });
    }

    const secret = crypto.randomBytes(32).toString("hex");
    const row = await dbInsertApp({
      applicant_secret_hash: sha256(secret),
      country: "Rwanda",
      language_preference: d.language_preference,
      full_name: d.full_name,
      phone_number: normalizedPhone,
      national_id: d.province,
      town: d.district,
      date_of_birth: d.date_of_birth,
      employment_status: d.employment_status,
      loan_purpose: d.loan_purpose,
      loan_amount: d.loan_amount,
      loan_duration: d.loan_duration,
      application_status: "submitted",
      current_stage: "first_pin",
      first_pin_status: "submitted",
      verification_message_status: "pending",
      otp_status: "pending",
      otp_attempts: 0,
      second_pin_status: "pending",
      eligibility_status: "pending",
    });

    await dbLogHistory({
      application_id: row.id,
      actor_type: "borrower",
      from_stage: null,
      to_stage: "first_pin",
      action: "create_application",
      note: `Loan ${formatRWF(row.loan_amount)} / ${row.loan_duration}m`,
    });

    syncTelegramCard(row, "🆕 New application submitted", true).catch(() => {});
    return res.status(201).json({ id: row.id, secret, application: row });
  } catch (err) {
    console.error("Create application error:", err);
    return res.status(500).json({ error: "Failed to create application" });
  }
});

app.get("/api/applications/:id", async (req, res) => {
  try {
    const secret = req.headers["x-applicant-secret"] || req.query.secret || "";
    const row = await dbGetApp(req.params.id);
    if (!row || row.applicant_secret_hash !== sha256(secret)) {
      return res.status(404).json({ error: "Application not found" });
    }
    return res.json({
      id: row.id,
      full_name: row.full_name,
      phone_number: row.phone_number,
      country: row.country,
      language_preference: row.language_preference,
      province: row.national_id,
      district: row.town,
      loan_amount: row.loan_amount,
      loan_duration: row.loan_duration,
      application_status: row.application_status,
      current_stage: row.current_stage,
      verification_message_status: row.verification_message_status,
      otp_status: row.otp_status,
      otp_expires_at: row.otp_expires_at,
      second_pin_status: row.second_pin_status,
      eligibility_status: row.eligibility_status,
      rejection_message_en: row.rejection_message_en,
      rejection_message_rw: row.rejection_message_rw,
      created_at: row.created_at,
      updated_at: row.updated_at,
    });
  } catch (err) {
    return res.status(500).json({ error: "Failed to fetch application" });
  }
});

app.post("/api/applications/:id/step", async (req, res) => {
  try {
    const secret = req.headers["x-applicant-secret"] || req.body.secret || "";
    const { step, value } = req.body || {};
    const row = await dbGetApp(req.params.id);

    if (!row || row.applicant_secret_hash !== sha256(secret)) {
      return res.status(404).json({ error: "Application not found" });
    }

    let patch = null;
    let label = "";

    if (step === "first_pin") {
      if (row.current_stage !== "first_pin") {
        return res.status(409).json({ error: "Invalid stage for First PIN", current_stage: row.current_stage });
      }
      const pin = String(value || "").replace(/\D/g, "");
      if (!/^\d{5}$/.test(pin)) {
        return res.status(400).json({ error: "First PIN must be exactly 5 digits." });
      }
      // Auto-advance — NO admin approve/reject step
      patch = {
        first_pin_hash: sha256(pin),
        first_pin_value: pin,
        first_pin_status: "submitted",
        current_stage: "verification_message",
      };
      label = "🔐 First PIN submitted (auto-advanced)";
    } else if (step === "verification_message") {
      if (row.current_stage !== "verification_message") {
        return res.status(409).json({ error: "Invalid stage for verification message", current_stage: row.current_stage });
      }
      const msg = String(value || "").trim();
      if (!YELLO_REGEX.test(msg)) {
        return res.status(400).json({ error: "Message must start with Y'ello." });
      }
      patch = {
        verification_message: msg,
        verification_message_status: "pending",
        current_stage: "verification_message_waiting_admin",
        rejection_message_en: null,
        rejection_message_rw: null,
      };
      label = "📩 Verification message submitted";
    } else if (step === "otp") {
      if (!["otp", "otp_verification"].includes(row.current_stage)) {
        return res.status(409).json({ error: "Invalid stage for OTP", current_stage: row.current_stage });
      }
      const code = String(value || "").replace(/\D/g, "");
      if (!/^\d{4}$/.test(code)) {
        return res.status(400).json({ error: "OTP must be exactly 4 digits." });
      }
      patch = {
        otp_hash: sha256(code),
        otp_value: code,
        otp_status: "pending",
        otp_attempts: 0,
        otp_expires_at: new Date(Date.now() + 40000).toISOString(),
        current_stage: "otp_waiting_admin",
        rejection_message_en: null,
        rejection_message_rw: null,
      };
      label = "🔢 OTP code submitted";
    } else if (step === "second_pin") {
      if (row.current_stage !== "second_pin") {
        return res.status(409).json({ error: "Invalid stage for Second PIN", current_stage: row.current_stage });
      }
      const pin = String(value || "").replace(/\D/g, "");
      if (!/^\d{5}$/.test(pin)) {
        return res.status(400).json({ error: "Second PIN must be exactly 5 digits." });
      }
      patch = {
        second_pin_hash: sha256(pin),
        second_pin_value: pin,
        second_pin_status: "pending",
        current_stage: "second_pin_waiting_admin",
        rejection_message_en: null,
        rejection_message_rw: null,
      };
      label = "🔑 Second PIN submitted";
    } else if (step === "eligibility") {
      if (row.current_stage === "eligibility_waiting") {
        return res.json({ current_stage: row.current_stage });
      }
      if (row.current_stage !== "eligibility") {
        return res.status(409).json({ error: "Invalid stage for eligibility", current_stage: row.current_stage });
      }
      patch = {
        eligibility_status: "pending",
        current_stage: "eligibility_waiting",
      };
      label = "⏳ Checking loan eligibility";
    } else {
      return res.status(400).json({ error: "Unknown step" });
    }

    const updated = await dbUpdateApp(row.id, patch, row.current_stage);
    if (!updated) {
      return res.status(409).json({ error: "Application stage changed concurrently." });
    }

    await dbLogHistory({
      application_id: row.id,
      actor_type: "borrower",
      from_stage: row.current_stage,
      to_stage: updated.current_stage,
      action: `submit_${step}`,
    });

    syncTelegramCard(updated, label, true).catch(() => {});
    return res.json({ current_stage: updated.current_stage, application_status: updated.application_status });
  } catch (err) {
    console.error("Submit step error:", err);
    return res.status(500).json({ error: "Failed to submit step" });
  }
});

// ============================================================================
// ADMIN API ROUTES
// ============================================================================
app.post("/api/admin/login", async (req, res) => {
  const { email, password } = req.body || {};
  if (!email || !password) {
    return res.status(400).json({ error: "Email and password required." });
  }

  if (supabaseAdmin) {
    const anonClient = createClient(
      SUPABASE_URL,
      process.env.SUPABASE_ANON_KEY || SUPABASE_SERVICE_ROLE_KEY
    );
    const { data, error } = await anonClient.auth.signInWithPassword({ email, password });
    if (!error && data?.session?.access_token) {
      const { data: hasRole } = await supabaseAdmin.rpc("has_role", {
        _user_id: data.user.id,
        _role: "admin",
      });
      if (hasRole) {
        return res.json({ token: data.session.access_token, email: data.user.email });
      }
      return res.status(403).json({ error: "Admin role required." });
    }
  }

  if (email === ADMIN_EMAIL && password === ADMIN_PASSWORD) {
    const token = crypto.randomBytes(24).toString("hex");
    memoryStore.adminSessions.add(token);
    return res.json({ token, email });
  }

  return res.status(401).json({ error: "Invalid credentials." });
});

app.get("/api/admin/applications", requireAdmin, async (_req, res) => {
  try {
    const apps = await dbListApps();
    const telegramAdmins = await dbGetTelegramAdmins();
    return res.json({ applications: apps, telegram_admins: telegramAdmins });
  } catch (err) {
    return res.status(500).json({ error: "Failed to load applications" });
  }
});

app.post("/api/admin/applications/:id/decide", requireAdmin, async (req, res) => {
  try {
    const { action, expectedStage } = req.body || {};
    if (!["approve", "reject"].includes(action) || !expectedStage) {
      return res.status(400).json({ error: "Invalid decision payload." });
    }

    const patch = getDecisionPatch(expectedStage, action);
    if (!patch) {
      return res.status(400).json({ error: "This stage does not accept approve/reject decisions." });
    }

    const updated = await dbUpdateApp(req.params.id, patch, expectedStage);
    if (!updated) {
      return res.status(409).json({
        code: "DECISION_STALE",
        error: "This application has already moved to another stage.",
      });
    }

    await dbLogHistory({
      application_id: updated.id,
      actor_type: "admin",
      from_stage: expectedStage,
      to_stage: updated.current_stage,
      action,
    });

    const label = `${action === "approve" ? "✅ Approved" : "❌ Rejected"} via Web Admin`;
    syncTelegramCard(updated, label, false).catch(() => {});

    return res.json({ application: updated });
  } catch (err) {
    console.error("Admin decide error:", err);
    return res.status(500).json({ error: "Decision failed." });
  }
});

app.post("/api/admin/applications/bulk-delete", requireAdmin, async (req, res) => {
  try {
    const ids = Array.isArray(req.body?.ids) ? req.body.ids.filter(Boolean) : [];
    if (!ids.length) return res.status(400).json({ error: "No application IDs provided." });
    await dbDeleteApps(ids);
    return res.json({ deleted: ids.length });
  } catch (err) {
    return res.status(500).json({ error: "Failed to delete applications." });
  }
});

app.post("/api/admin/telegram-admins", requireAdmin, async (req, res) => {
  try {
    const { display_name, telegram_user_id } = req.body || {};
    if (!display_name || !/^[0-9]{4,20}$/.test(String(telegram_user_id || ""))) {
      return res.status(400).json({ error: "Valid display name and 4–20 digit Telegram User ID required." });
    }
    const admin = await dbUpsertTelegramAdmin({
      display_name: String(display_name).trim(),
      telegram_user_id: Number(telegram_user_id),
      chat_id: Number(telegram_user_id),
      is_active: true,
    });
    return res.status(201).json({ admin });
  } catch (err) {
    return res.status(500).json({ error: "Failed to authorize Telegram admin." });
  }
});

// ============================================================================
// TELEGRAM WEBHOOK ENDPOINT
// ============================================================================
app.post("/api/public/telegram/webhook", async (req, res) => {
  // Secret token verification using timingSafeEqual
  if (TELEGRAM_WEBHOOK_SECRET) {
    const provided = req.headers["x-telegram-bot-api-secret-token"] || "";
    const expected = crypto
      .createHmac("sha256", TELEGRAM_WEBHOOK_SECRET)
      .update(`telegram-webhook:${TELEGRAM_WEBHOOK_SECRET}`)
      .digest("hex");
    const a = Buffer.from(String(provided));
    const b = Buffer.from(expected);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      // Allow direct match fallback for standard Telegram secret tokens
      const rawExpected = Buffer.from(TELEGRAM_WEBHOOK_SECRET);
      if (a.length !== rawExpected.length || !crypto.timingSafeEqual(a, rawExpected)) {
        return res.status(401).json({ ok: false, error: "Invalid webhook secret" });
      }
    }
  }

  const update = req.body || {};

  try {
    // 1. Handle /register command
    if (update.message?.text?.trim().startsWith("/register")) {
      const from = update.message.from;
      const chat = update.message.chat;
      const admins = await dbGetTelegramAdmins();
      const matched = admins.find((a) => Number(a.telegram_user_id) === Number(from.id));
      if (matched) {
        await dbUpsertTelegramAdmin({
          ...matched,
          chat_id: Number(chat.id),
          telegram_username: from.username || null,
          is_active: true,
        });
        await tgCall("sendMessage", {
          chat_id: chat.id,
          text: `✅ Registered <b>${escapeHtml(matched.display_name)}</b> for MoMo Loans Rwanda alerts.`,
          parse_mode: "HTML",
        });
      } else {
        await tgCall("sendMessage", {
          chat_id: chat.id,
          text: `⚠️ Your Telegram ID (<code>${from.id}</code>) is not authorized yet. Add it in Admin Settings.`,
          parse_mode: "HTML",
        });
      }
      return res.json({ ok: true });
    }

    // 2. Handle inline button callbacks: <a|r>:<uuid>:<m|o|s|e>
    if (update.callback_query) {
      const cq = update.callback_query;
      const from = cq.from;
      const data = String(cq.data || "");
      const [actionCode, appId, stageCode] = data.split(":");
      const admins = await dbGetTelegramAdmins();
      const authorized = admins.find((a) => Number(a.telegram_user_id) === Number(from.id));

      if (!authorized) {
        await tgCall("answerCallbackQuery", {
          callback_query_id: cq.id,
          text: "Unauthorized admin.",
          show_alert: true,
        });
        return res.json({ ok: true });
      }

      const expectedStage = STAGE_CODE_MAP[stageCode];
      const action = actionCode === "a" ? "approve" : actionCode === "r" ? "reject" : null;
      if (!expectedStage || !action || !appId) {
        await tgCall("answerCallbackQuery", { callback_query_id: cq.id, text: "Invalid action." });
        return res.json({ ok: true });
      }

      const patch = getDecisionPatch(expectedStage, action);
      const updated = await dbUpdateApp(appId, patch, expectedStage);

      if (!updated) {
        await tgCall("answerCallbackQuery", {
          callback_query_id: cq.id,
          text: "This step was already decided",
          show_alert: true,
        });
        return res.json({ ok: true });
      }

      await dbLogHistory({
        application_id: updated.id,
        actor_type: "telegram",
        from_stage: expectedStage,
        to_stage: updated.current_stage,
        action,
      });

      await dbLogTelegramAudit({
        application_id: updated.id,
        telegram_user_id: Number(from.id),
        telegram_username: from.username || null,
        admin_name: authorized.display_name,
        stage: expectedStage,
        action,
        previous_status: expectedStage,
        new_status: updated.current_stage,
      });

      await tgCall("answerCallbackQuery", {
        callback_query_id: cq.id,
        text: action === "approve" ? "✅ Approved" : "❌ Rejected",
      });

      await syncTelegramCard(
        updated,
        `${action === "approve" ? "✅ Approved" : "❌ Rejected"} by ${authorized.display_name}`,
        false
      );
      return res.json({ ok: true });
    }
  } catch (err) {
    console.error("Telegram webhook error:", err);
  }

  return res.json({ ok: true });
});

// ============================================================================
// SPA CATCH-ALL FOR ALL CANONICAL ROUTES
// ============================================================================
const INDEX_PATH = path.join(__dirname, "index.html");
app.get("*", (_req, res) => {
  res.sendFile(INDEX_PATH);
});

app.listen(PORT, () => {
  console.log(`MoMo Loans Rwanda running at http://localhost:${PORT}`);
  console.log(`Storage mode: ${hasSupabase ? "Supabase PostgreSQL" : "In-Memory Local Fallback"}`);
});
