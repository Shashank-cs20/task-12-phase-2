1. KMS signing key + IAM — infra/modules/signing-service/main.tf

resource "aws_kms_key" "signing" {
  description              = "${var.app_name}-${var.environment}-signing-key"
  key_usage                = "SIGN_VERIFY"
  customer_master_key_spec = "ECC_NIST_P256"
  deletion_window_in_days  = 7
  tags                     = { Environment = var.environment }
}

resource "aws_kms_alias" "signing" {
  name          = "alias/${var.app_name}-${var.environment}-signing"
  target_key_id = aws_kms_key.signing.key_id
}

resource "aws_iam_policy" "signing_access" {
  name = "${var.app_name}-${var.environment}-signing-access"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["kms:Sign", "kms:GetPublicKey"]
        Resource = aws_kms_key.signing.arn
      },
      {
        Effect   = "Allow"
        Action   = ["kms:Verify"]
        Resource = aws_kms_key.signing.arn
      }
    ]
  })
}

terraform apply -var-file="terraform.tfvars"

2. Database — migrations/007_signing_requests.sql

CREATE TABLE signing_requests (
  id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id      UUID        NOT NULL,
  payload_hash TEXT        NOT NULL,
  signature    TEXT,
  key_id       TEXT        NOT NULL,
  status       TEXT        NOT NULL DEFAULT 'pending',
  signed_at    TIMESTAMPTZ,
  created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_signing_requests_user_id ON signing_requests(user_id);
CREATE INDEX idx_signing_requests_status  ON signing_requests(status);


3. Sign + verify service — src/signing.js

const { KMSClient, SignCommand, VerifyCommand, GetPublicKeyCommand } = require('@aws-sdk/client-kms');
const crypto = require('crypto');
const { v4: uuid } = require('uuid');

const kms = new KMSClient({ region: process.env.AWS_REGION });
const KEY_ID = process.env.SIGNING_KEY_ID;

const signPayload = async (req, res) => {
  const { payload } = req.body;
  const { user_id } = req.user;

  const digest = crypto.createHash('sha256').update(JSON.stringify(payload)).digest();
  const id = uuid();

  await db.query(
    INSERT INTO signing_requests (id, user_id, payload_hash, key_id)
     VALUES ($1,$2,$3,$4),
    [id, user_id, digest.toString('hex'), KEY_ID]
  );

  const result = await kms.send(new SignCommand({
    KeyId: KEY_ID,
    Message: digest,
    MessageType: 'DIGEST',
    SigningAlgorithm: 'ECDSA_SHA_256'
  }));

  const signature = Buffer.from(result.Signature).toString('base64');

  await db.query(
    UPDATE signing_requests SET signature=$1, status='signed', signed_at=NOW() WHERE id=$2,
    [signature, id]
  );

  res.json({ id, signature, key_id: KEY_ID });
};

const verifySignature = async (req, res) => {
  const { payload, signature } = req.body;
  const digest = crypto.createHash('sha256').update(JSON.stringify(payload)).digest();

  const result = await kms.send(new VerifyCommand({
    KeyId: KEY_ID,
    Message: digest,
    MessageType: 'DIGEST',
    Signature: Buffer.from(signature, 'base64'),
    SigningAlgorithm: 'ECDSA_SHA_256'
  }));

  res.json({ valid: result.SignatureValid });
};

const getPublicKey = async (req, res) => {
  const result = await kms.send(new GetPublicKeyCommand({ KeyId: KEY_ID }));
  res.json({ public_key: Buffer.from(result.PublicKey).toString('base64') });
};

app.post('/sign', signPayload);
app.post('/verify', verifySignature);
app.get('/public-key', getPublicKey);

4. Kubernetes config

kubectl create secret generic signing-secrets \
  --from-literal=SIGNING_KEY_ID=alias/placemux-prod-signing \
  --from-literal=AWS_REGION=ap-south-1 \
  -n production
k8s/production/netpol-signing.yaml

apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-kms-egress
  namespace: production
spec:
  podSelector:
    matchLabels:
      app: my-app
  policyTypes:
    - Egress
  egress:
    - ports:
        - port: 443

Expected output:

kms key         KeyState: Enabled, KeyUsage: SIGN_VERIFY
sign            returns id + base64 signature + key_id
verify          { "valid": true }
db              row present, status='signed', signed_at populated

<img width="1536" height="1024" alt=" ss2120" src="https://github.com/user-attachments/assets/94d918f7-27a1-4bb2-a5ca-ea757945b37c" />
