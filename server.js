import express from 'express';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  AUTHORITATIVE_CATALOG,
  INDIAN_STATES,
  getPublicGatewayConfig,
  createYoupiPaymentSession,
  getPaymentStatus,
  submitPaymentUtr,
  verifyAndProcessYoupiWebhook,
  validateIndianMobile
} from './youpi-gateway.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const HOST = '0.0.0.0';
const ENTRY_HTML = path.join(__dirname, 'i sok project.html');

// Capture raw body for YouPI-PG HMAC webhook signature verification
app.use(express.json({
  limit: '32kb',
  verify: (req, _res, buf) => {
    req.rawBody = buf.toString('utf8');
  }
}));

// Serve only approved public image and asset directories (never expose backend source or youpi-pg repo)
app.use('/src/assets/images', express.static(path.join(__dirname, 'src', 'assets', 'images'), { maxAge: '1d' }));
app.use('/assets', express.static(path.join(__dirname, 'public', 'assets'), { maxAge: '1d' }));

// API Routes
app.get('/api/catalog', (_req, res) => {
  res.json({
    products: AUTHORITATIVE_CATALOG,
    states: INDIAN_STATES
  });
});

app.get('/api/payments/config', (_req, res) => {
  res.json(getPublicGatewayConfig());
});

app.post('/api/payments/create', async (req, res) => {
  try {
    const result = await createYoupiPaymentSession({
      items: req.body?.items,
      promoCode: req.body?.promoCode,
      customer: req.body?.customer
    });
    if (!result.ok) {
      return res.status(result.status).json({
        error: result.error,
        fieldErrors: result.fieldErrors || {}
      });
    }
    return res.status(result.status).json(result.data);
  } catch (err) {
    console.error('Payment creation error:', err);
    return res.status(500).json({ error: 'Unable to initialize YouPI-PG payment session.' });
  }
});

app.get('/api/payments/:paymentId/status', (req, res) => {
  const orderToken = req.get('X-Order-Token');
  const result = getPaymentStatus(req.params.paymentId, orderToken);
  if (!result.ok) {
    return res.status(result.status).json({ error: result.error });
  }
  return res.status(200).json(result.data);
});

app.post('/api/payments/:paymentId/submit-utr', (req, res) => {
  const orderToken = req.get('X-Order-Token');
  const result = submitPaymentUtr(req.params.paymentId, orderToken, req.body?.utr);
  if (!result.ok) {
    return res.status(result.status).json({ error: result.error });
  }
  return res.status(200).json(result.data);
});

app.post('/api/webhooks/youpi', (req, res) => {
  const result = verifyAndProcessYoupiWebhook(
    req.rawBody || JSON.stringify(req.body || {}),
    req.get('X-Gateway-Signature'),
    req.get('X-Gateway-Timestamp'),
    req.get('X-Gateway-Delivery-Id')
  );
  if (!result.ok) {
    return res.status(result.status).json({ error: result.error });
  }
  return res.status(200).json({ received: true, orderStatus: result.orderStatus });
});

app.post('/api/bulk-inquiry', (req, res) => {
  const fullName = String(req.body?.fullName ?? '').trim();
  const occasion = String(req.body?.occasion ?? '').trim();
  const email = String(req.body?.email ?? '').trim();
  const mobileCheck = validateIndianMobile(req.body?.mobile);
  const errors = {};

  if (fullName.length < 3 || !/^[A-Za-z\s.'-]{3,80}$/.test(fullName)) {
    errors.fullName = 'Enter a valid full name.';
  }
  if (occasion.length < 2) {
    errors.occasion = 'Enter your company or event occasion.';
  }
  if (!mobileCheck.valid) {
    errors.mobile = mobileCheck.message;
  }
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)) {
    errors.email = 'Enter a valid email address.';
  }

  if (Object.keys(errors).length > 0) {
    return res.status(400).json({ error: 'Please correct the highlighted fields.', fieldErrors: errors });
  }

  return res.status(201).json({
    ok: true,
    referenceId: `BULK-${Date.now().toString(36).toUpperCase()}`
  });
});

app.get('/', (_req, res) => {
  res.sendFile(ENTRY_HTML);
});

app.get('*', (req, res) => {
  if (req.path.startsWith('/api/')) {
    return res.status(404).json({ error: 'API endpoint not found.' });
  }
  return res.sendFile(ENTRY_HTML);
});

app.listen(PORT, HOST, () => {
  console.log(`I ' Sok storefront & YouPI-PG gateway running at http://${HOST}:${PORT}`);
});
