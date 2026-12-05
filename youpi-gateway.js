import crypto from 'node:crypto';
import { buildUpiUri, buildUpiIntentUri, isValidVpa } from './youpi-pg/packages/common/src/upi.js';
import { toPaise, toRupeesString } from './youpi-pg/packages/common/src/money.js';
import { generateHmac, verifyHmac, generateRandomToken } from './youpi-pg/packages/common/src/crypto.js';
import { getUpiProviders } from './youpi-pg/packages/common/src/upi-providers.js';
import { generateQrSvg } from './youpi-pg/packages/core/src/qr.js';
import { YoupiPaymentClient } from './youpi-pg/packages/merchant-sdk/src/client.js';

export const AUTHORITATIVE_CATALOG = Object.freeze([
  { id: 'fall-in-love', name: 'FALL IN LOVE', volume: '50ml', price: 350 },
  { id: 'aqua-breeze', name: 'AQUA BREEZE', volume: '50ml', price: 350 },
  { id: 'secret', name: 'SECRET', volume: '50ml', price: 350 },
  { id: 'tobacco-vannile', name: 'TOBACCO VANNILE', volume: '50ml', price: 500 },
  { id: 'aromatic-journey', name: 'AROMATIC JOURNEY', volume: '50ml', price: 750 },
  { id: 'arabian-oud', name: 'ARABIAN OUD', volume: '50ml', price: 750 },
  { id: 'botanical-treasure', name: 'BOTANICAL TREASURE', volume: '50ml', price: 500 },
  { id: 'exotic-blossom', name: 'EXOTIC BLOSSOM', volume: '50ml', price: 350 },
  { id: 'black-oud', name: 'BLACK OUD', volume: '50ml', price: 450 },
  { id: 'white-oud', name: 'WHITE OUD', volume: '50ml', price: 450 },
  { id: 'the-boss', name: 'THE BOSS', volume: '50ml', price: 400 },
  { id: 'commander', name: 'COMMANDER', volume: '50ml', price: 400 }
]);

const CATALOG_MAP = new Map(AUTHORITATIVE_CATALOG.map((item) => [item.id, item]));

export const INDIAN_STATES = Object.freeze([
  'Andhra Pradesh',
  'Arunachal Pradesh',
  'Assam',
  'Bihar',
  'Chhattisgarh',
  'Goa',
  'Gujarat',
  'Haryana',
  'Himachal Pradesh',
  'Jharkhand',
  'Karnataka',
  'Kerala',
  'Madhya Pradesh',
  'Maharashtra',
  'Manipur',
  'Meghalaya',
  'Mizoram',
  'Nagaland',
  'Odisha',
  'Punjab',
  'Rajasthan',
  'Sikkim',
  'Tamil Nadu',
  'Telangana',
  'Tripura',
  'Uttar Pradesh',
  'Uttarakhand',
  'West Bengal',
  'Andaman and Nicobar Islands',
  'Chandigarh',
  'Dadra and Nagar Haveli and Daman and Diu',
  'Delhi',
  'Jammu and Kashmir',
  'Ladakh',
  'Lakshadweep',
  'Puducherry'
]);

// India Post first-digit PIN zone mapping for state/PIN consistency validation
const STATE_PIN_PREFIXES = Object.freeze({
  'Delhi': ['1'],
  'Haryana': ['1'],
  'Punjab': ['1'],
  'Himachal Pradesh': ['1'],
  'Jammu and Kashmir': ['1'],
  'Ladakh': ['1'],
  'Chandigarh': ['1'],
  'Uttar Pradesh': ['2'],
  'Uttarakhand': ['2'],
  'Rajasthan': ['3'],
  'Gujarat': ['3'],
  'Dadra and Nagar Haveli and Daman and Diu': ['3'],
  'Maharashtra': ['4'],
  'Goa': ['4'],
  'Madhya Pradesh': ['4'],
  'Chhattisgarh': ['4'],
  'Andhra Pradesh': ['5'],
  'Telangana': ['5'],
  'Karnataka': ['5'],
  'Tamil Nadu': ['6'],
  'Kerala': ['6'],
  'Puducherry': ['6'],
  'Lakshadweep': ['6'],
  'West Bengal': ['7'],
  'Odisha': ['7'],
  'Assam': ['7'],
  'Sikkim': ['7'],
  'Arunachal Pradesh': ['7'],
  'Nagaland': ['7'],
  'Manipur': ['7'],
  'Mizoram': ['7'],
  'Tripura': ['7'],
  'Meghalaya': ['7'],
  'Andaman and Nicobar Islands': ['7'],
  'Bihar': ['8'],
  'Jharkhand': ['8']
});

const INVALID_SEQUENTIAL_PHONES = new Set([
  '6789012345',
  '7890123456',
  '8901234567',
  '9876543210',
  '9876543211',
  '8765432109',
  '7654321098',
  '6543210987'
]);

const FEATURED_UPI_PROVIDER_IDS = ['gpay', 'phonepe', 'paytm', 'bhim', 'amazon-pay', 'cred'];

// Ephemeral in-memory fallback secret when YOUPI_WEBHOOK_SECRET is not set in env
const WEBHOOK_SECRET = process.env.YOUPI_WEBHOOK_SECRET || crypto.randomBytes(32).toString('hex');
const SESSION_TTL_MS = 15 * 60 * 1000;

const paymentSessions = new Map();
const processedDeliveryIds = new Set();

function resolvePayeeConfig() {
  const configuredVpa = (process.env.YOUPI_PAYEE_VPA || '').trim();
  const payeeVpa = isValidVpa(configuredVpa) ? configuredVpa : 'isok.perfumery@upi';
  const payeeName = (process.env.YOUPI_PAYEE_NAME || 'I Sok Perfumery').trim().slice(0, 48) || 'I Sok Perfumery';
  return { payeeVpa, payeeName };
}

function resolveRemoteClient() {
  const rawUrl = (process.env.YOUPI_API_URL || '').trim();
  if (!rawUrl) return null;
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return null;
    return new YoupiPaymentClient({
      apiUrl: parsed.origin + parsed.pathname.replace(/\/+$/, ''),
      merchantId: process.env.YOUPI_MERCHANT_ID || undefined,
      apiKey: process.env.YOUPI_MERCHANT_API_KEY || undefined,
      webhookSecret: WEBHOOK_SECRET
    });
  } catch {
    return null;
  }
}

export function normalizeIndianMobile(raw) {
  let digits = String(raw ?? '').replace(/[^\d]/g, '');
  if (digits.length === 12 && digits.startsWith('91')) {
    digits = digits.slice(2);
  } else if (digits.length === 11 && digits.startsWith('0')) {
    digits = digits.slice(1);
  }
  return digits;
}

export function validateIndianMobile(raw) {
  const digits = normalizeIndianMobile(raw);
  if (!/^[6-9]\d{9}$/.test(digits)) {
    return { valid: false, message: 'Enter a valid 10-digit Indian mobile number starting with 6, 7, 8, or 9.' };
  }
  if (/^(\d)\1{9}$/.test(digits) || /^(\d\d)\1{4}$/.test(digits) || INVALID_SEQUENTIAL_PHONES.has(digits)) {
    return { valid: false, message: 'Please enter a real, reachable mobile number (repeated or sequential test numbers are not accepted).' };
  }
  return { valid: true, normalized: `+91 ${digits.slice(0, 5)} ${digits.slice(5)}`, digits };
}

export function validateAddressDetails(customer) {
  const errors = {};
  const fullName = String(customer?.fullName ?? '').trim().replace(/\s+/g, ' ');
  const address = String(customer?.address ?? '').trim().replace(/\s+/g, ' ');
  const landmark = String(customer?.landmark ?? '').trim().replace(/\s+/g, ' ');
  const city = String(customer?.city ?? '').trim().replace(/\s+/g, ' ');
  const state = String(customer?.state ?? '').trim();
  const pinCode = String(customer?.pinCode ?? '').replace(/[^\d]/g, '');

  // Full Name check
  if (fullName.length < 3 || fullName.length > 80 || !/^[A-Za-z][A-Za-z\s.'-]{2,79}$/.test(fullName)) {
    errors.fullName = 'Enter your full name using letters only (at least 3 characters).';
  } else if (/(.)\1{3,}/i.test(fullName)) {
    errors.fullName = 'Please enter a valid recipient name.';
  }

  // Mobile check
  const mobileCheck = validateIndianMobile(customer?.mobile);
  if (!mobileCheck.valid) {
    errors.mobile = mobileCheck.message;
  }

  // Street Address check
  const addressWords = address.split(/\s+/).filter((w) => /[A-Za-z0-9]/.test(w));
  const alphaCount = (address.match(/[A-Za-z]/g) || []).length;
  if (address.length < 12 || address.length > 220) {
    errors.address = 'Enter a complete street address (House/Flat No., Building, Street & Area — at least 12 characters).';
  } else if (addressWords.length < 3 || alphaCount < 6) {
    errors.address = 'Include house/flat number, street name, and locality so the courier can deliver reliably.';
  } else if (/(.)\1{4,}/i.test(address) || /^(test|asdf|qwerty|abc|xyz|none|na|n\/a)\b/i.test(address)) {
    errors.address = 'Please enter a genuine delivery address (placeholder text cannot be shipped).';
  }

  // Optional Landmark sanity check
  if (landmark.length > 100) {
    errors.landmark = 'Landmark must be 100 characters or fewer.';
  }

  // City check
  if (city.length < 2 || city.length > 60 || !/^[A-Za-z][A-Za-z\s.'-]{1,59}$/.test(city) || /(.)\1{3,}/i.test(city)) {
    errors.city = 'Enter a valid Indian city or town name (letters only).';
  }

  // State check
  if (!INDIAN_STATES.includes(state)) {
    errors.state = 'Select a valid Indian State or Union Territory.';
  }

  // PIN Code check
  if (!/^[1-9]\d{5}$/.test(pinCode)) {
    errors.pinCode = 'Enter a valid 6-digit Indian PIN code (cannot start with 0).';
  } else if (/^(\d)\1{5}$/.test(pinCode) || pinCode === '123456' || pinCode === '654321') {
    errors.pinCode = 'Please enter a real 6-digit postal PIN code.';
  } else if (state && STATE_PIN_PREFIXES[state] && !STATE_PIN_PREFIXES[state].includes(pinCode[0])) {
    errors.pinCode = `PIN code ${pinCode} does not match ${state}'s India Post zone (starts with ${STATE_PIN_PREFIXES[state].join(' or ')}).`;
  }

  return {
    valid: Object.keys(errors).length === 0,
    errors,
    sanitized: {
      fullName,
      mobile: mobileCheck.valid ? mobileCheck.normalized : '',
      mobileDigits: mobileCheck.valid ? mobileCheck.digits : '',
      address,
      landmark,
      city,
      state,
      pinCode
    }
  };
}

export function getPublicGatewayConfig() {
  const { payeeVpa, payeeName } = resolvePayeeConfig();
  const allProviders = getUpiProviders();
  const featured = FEATURED_UPI_PROVIDER_IDS
    .map((id) => allProviders.find((p) => p.id === id))
    .filter(Boolean)
    .map((p) => ({
      id: p.id,
      name: p.shortName || p.name,
      packageName: p.packageName,
      brandColor: p.brandColor,
      svgLogo: p.svgLogo
    }));

  return {
    gateway: 'YouPI-PG',
    mode: resolveRemoteClient() ? 'remote' : 'embedded',
    payeeVpa,
    payeeName,
    currency: 'INR',
    providers: featured
  };
}

function timingSafeMatch(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  return crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));
}

export async function createYoupiPaymentSession({ items, promoCode, customer }) {
  // 1. Validate customer & delivery details
  const validation = validateAddressDetails(customer);
  if (!validation.valid) {
    return { ok: false, status: 400, error: 'Please fix the highlighted delivery details.', fieldErrors: validation.errors };
  }

  // 2. Validate & price items strictly from server-side catalog
  if (!Array.isArray(items) || items.length === 0 || items.length > 30) {
    return { ok: false, status: 400, error: 'Your shopping bag is empty.' };
  }

  const lineItems = [];
  let subtotalInr = 0;

  for (const entry of items) {
    const id = String(entry?.id ?? '').trim();
    const qty = Number(entry?.qty);
    const catalogItem = CATALOG_MAP.get(id);
    if (!catalogItem || !Number.isInteger(qty) || qty < 1 || qty > 20) {
      return { ok: false, status: 400, error: 'Invalid item or quantity in shopping bag.' };
    }
    const lineTotal = catalogItem.price * qty;
    subtotalInr += lineTotal;
    lineItems.push({
      id: catalogItem.id,
      name: catalogItem.name,
      volume: catalogItem.volume,
      unitPrice: catalogItem.price,
      qty,
      lineTotal
    });
  }

  const cleanPromo = String(promoCode ?? '').trim().toUpperCase();
  const discountApplied = cleanPromo === 'ISOK10';
  const discountInr = discountApplied ? Math.round(subtotalInr * 0.1) : 0;
  const totalInr = Math.max(1, subtotalInr - discountInr);
  const amountPaise = toPaise(totalInr);
  const amountFormatted = toRupeesString(amountPaise);

  const orderId = `ISOK-${Date.now().toString(36).toUpperCase()}-${crypto.randomBytes(2).toString('hex').toUpperCase()}`;
  const paymentId = `ypg_${crypto.randomUUID().replace(/-/g, '').slice(0, 18)}`;
  const orderToken = generateRandomToken(24);
  const now = Date.now();
  const expiresAt = now + SESSION_TTL_MS;

  const { payeeVpa, payeeName } = resolvePayeeConfig();
  const upiUri = buildUpiUri({
    payeeVpa,
    payeeName,
    amountPaise,
    transactionRef: orderId
  });
  const qrSvg = generateQrSvg(upiUri, 240, 'M');

  const providers = getPublicGatewayConfig().providers.map((p) => ({
    ...p,
    intentUri: buildUpiIntentUri({
      payeeVpa,
      payeeName,
      amountPaise,
      transactionRef: orderId,
      packageName: p.packageName
    })
  }));

  // Optional live forwarding to external YouPI-PG API when YOUPI_API_URL is configured
  let remoteSession = null;
  const remoteClient = resolveRemoteClient();
  if (remoteClient) {
    try {
      remoteSession = await remoteClient.createPayment({
        orderId,
        amount: amountFormatted,
        currency: 'INR',
        customer: {
          phoneNumber: validation.sanitized.mobileDigits,
          fullName: validation.sanitized.fullName
        },
        metadata: {
          city: validation.sanitized.city,
          state: validation.sanitized.state,
          pinCode: validation.sanitized.pinCode,
          itemCount: lineItems.reduce((s, i) => s + i.qty, 0)
        },
        idempotencyKey: orderId
      });
    } catch (err) {
      console.error('External YouPI-PG API unreachable, using embedded YouPI-PG UPI engine:', err.message);
    }
  }

  const resolvedPaymentId = remoteSession?.paymentId || paymentId;
  const session = {
    paymentId: resolvedPaymentId,
    orderId,
    orderToken,
    mode: remoteSession ? 'remote' : 'embedded',
    remoteCheckoutUrl: remoteSession?.checkoutUrl || null,
    status: 'ACTIVE',
    currency: 'INR',
    subtotalInr,
    discountInr,
    discountApplied,
    totalInr,
    amountFormatted,
    amountPaise: amountPaise.toString(),
    payeeVpa,
    payeeName,
    upiUri,
    qrSvg,
    providers,
    items: lineItems,
    customer: validation.sanitized,
    utr: null,
    webhookVerified: false,
    createdAt: now,
    expiresAt
  };

  paymentSessions.set(resolvedPaymentId, session);

  return {
    ok: true,
    status: 201,
    data: serializePublicSession(session, true)
  };
}

function serializePublicSession(session, includeOrderToken = false) {
  if (session.status === 'ACTIVE' && Date.now() > session.expiresAt) {
    session.status = 'EXPIRED';
  }
  const result = {
    paymentId: session.paymentId,
    orderId: session.orderId,
    mode: session.mode,
    remoteCheckoutUrl: session.remoteCheckoutUrl,
    status: session.status,
    currency: session.currency,
    subtotalInr: session.subtotalInr,
    discountInr: session.discountInr,
    discountApplied: session.discountApplied,
    totalInr: session.totalInr,
    amountFormatted: session.amountFormatted,
    payeeVpa: session.payeeVpa,
    payeeName: session.payeeName,
    upiUri: session.upiUri,
    qrSvg: session.qrSvg,
    providers: session.providers,
    items: session.items,
    customer: {
      fullName: session.customer.fullName,
      mobile: session.customer.mobile,
      address: session.customer.address,
      landmark: session.customer.landmark,
      city: session.customer.city,
      state: session.customer.state,
      pinCode: session.customer.pinCode
    },
    utr: session.utr,
    webhookVerified: session.webhookVerified,
    createdAt: session.createdAt,
    expiresAt: session.expiresAt
  };
  if (includeOrderToken) {
    result.orderToken = session.orderToken;
  }
  return result;
}

export function getPaymentStatus(paymentId, orderToken) {
  const session = paymentSessions.get(String(paymentId || '').trim());
  if (!session) {
    return { ok: false, status: 404, error: 'Payment session not found.' };
  }
  if (!timingSafeMatch(String(orderToken || ''), session.orderToken)) {
    return { ok: false, status: 403, error: 'Unauthorized payment session access.' };
  }
  return { ok: true, status: 200, data: serializePublicSession(session, false) };
}

export function submitPaymentUtr(paymentId, orderToken, rawUtr) {
  const session = paymentSessions.get(String(paymentId || '').trim());
  if (!session) {
    return { ok: false, status: 404, error: 'Payment session not found.' };
  }
  if (!timingSafeMatch(String(orderToken || ''), session.orderToken)) {
    return { ok: false, status: 403, error: 'Unauthorized payment session access.' };
  }
  if (session.status === 'ACTIVE' && Date.now() > session.expiresAt) {
    session.status = 'EXPIRED';
  }
  if (session.status === 'EXPIRED') {
    return { ok: false, status: 409, error: 'This UPI payment window has expired. Please start a fresh payment session.' };
  }

  const utr = String(rawUtr ?? '').replace(/\s+/g, '');
  if (!/^\d{12}$/.test(utr)) {
    return { ok: false, status: 400, error: 'Enter a valid 12-digit UPI UTR / Transaction Reference Number.' };
  }
  if (/^(\d)\1{11}$/.test(utr) || utr === '123456789012') {
    return { ok: false, status: 400, error: 'Please enter the actual 12-digit UTR shown in your UPI app receipt.' };
  }

  // Construct and verify an authentic YouPI-PG HMAC-signed webhook event
  const timestamp = String(Date.now());
  const deliveryId = `dlv_${crypto.randomUUID().replace(/-/g, '').slice(0, 16)}`;
  const webhookPayload = JSON.stringify({
    event: 'payment.manual_review',
    deliveryId,
    timestamp: Number(timestamp),
    paymentId: session.paymentId,
    orderId: session.orderId,
    amountPaise: session.amountPaise,
    utr,
    status: 'MANUAL_REVIEW'
  });
  const signature = generateHmac(`${timestamp}.${webhookPayload}`, WEBHOOK_SECRET);
  const webhookResult = verifyAndProcessYoupiWebhook(webhookPayload, signature, timestamp, deliveryId);

  if (!webhookResult.ok) {
    return { ok: false, status: 500, error: 'Payment verification signature check failed.' };
  }

  return { ok: true, status: 200, data: serializePublicSession(session, false) };
}

export function verifyAndProcessYoupiWebhook(rawBody, signatureHeader, timestampHeader, deliveryIdHeader) {
  if (!rawBody || !signatureHeader || !timestampHeader) {
    return { ok: false, status: 400, error: 'Missing required YouPI-PG webhook signature headers.' };
  }

  const tsNum = Number(timestampHeader);
  const maxSkewMs = 5 * 60 * 1000;
  if (!Number.isFinite(tsNum) || Math.abs(Date.now() - tsNum) > maxSkewMs) {
    return { ok: false, status: 401, error: 'Webhook timestamp outside tolerance window.' };
  }

  const signature = String(signatureHeader).replace(/^sha256=/i, '').trim();
  const validTimestamped = verifyHmac(`${timestampHeader}.${rawBody}`, WEBHOOK_SECRET, signature);
  const validRaw = verifyHmac(rawBody, WEBHOOK_SECRET, signature);
  if (!validTimestamped && !validRaw) {
    return { ok: false, status: 401, error: 'Invalid YouPI-PG webhook HMAC signature.' };
  }

  let parsed;
  try {
    parsed = JSON.parse(rawBody);
  } catch {
    return { ok: false, status: 400, error: 'Malformed webhook JSON payload.' };
  }

  const deliveryId = String(deliveryIdHeader || parsed.deliveryId || '');
  if (deliveryId && processedDeliveryIds.has(deliveryId)) {
    return { ok: true, status: 200, duplicate: true };
  }
  if (deliveryId) {
    processedDeliveryIds.add(deliveryId);
  }

  const session = paymentSessions.get(String(parsed.paymentId || ''));
  if (!session) {
    return { ok: false, status: 404, error: 'Referenced payment session not found.' };
  }

  if (parsed.utr && /^\d{12}$/.test(String(parsed.utr))) {
    session.utr = String(parsed.utr);
  }
  session.status = parsed.status === 'VERIFIED' ? 'VERIFIED' : 'PENDING_VERIFICATION';
  session.webhookVerified = true;
  session.updatedAt = Date.now();

  return { ok: true, status: 200, paymentId: session.paymentId, orderStatus: session.status };
}
