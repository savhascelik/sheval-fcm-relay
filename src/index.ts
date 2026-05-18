/**
 * Heval — FCM Relay Cloud Function
 *
 * Bu fonksiyon, Heval uygulamasının cihazlar arası E2EE iletişimini sağlar.
 * Gelen HTTP POST isteğindeki encrypted envelope'u Firebase Admin SDK
 * üzerinden peer cihaza FCM data message olarak iletir.
 *
 * **Black Box Prensibi:** Bu relay yalnızca şifreli ciphertext taşır;
 * plain payload'a hiçbir noktada erişimi yoktur. Log'a yalnızca
 * kategorik metadata (message_type, priority, başarı/hata durumu) yazılır.
 *
 * **Endpoint:** POST /relay
 *
 * **Request Body:**
 * {
 *   "peer_token": "<FCM registration token>",
 *   "priority": "high" | "normal",
 *   "message_type": "ALERT_CRITICAL" | "BATCH_DAILY" | ...,
 *   "protocol_version": "1",
 *   "sender_role": "CHILD" | "PARENT",
 *   "timestamp_ms": "1234567890",
 *   "nonce": "<base64url>",
 *   "ciphertext": "<base64url>",
 *   "aad": "<base64url>" (optional)
 * }
 *
 * **Response:**
 * - 200: Mesaj başarıyla gönderildi
 * - 400: Geçersiz request body
 * - 410: Peer token geçersiz (TOKEN_INVALID)
 * - 429: FCM kota aşımı
 * - 500: Sunucu hatası
 */

import * as functions from "firebase-functions/v2/https";
import * as admin from "firebase-admin";
import { logger } from "firebase-functions";

// Firebase Admin SDK'yı başlat — Cloud Functions v2'de explicit
// credential gerekebilir; applicationDefault() ile proje SA'sını kullan.
admin.initializeApp({
  credential: admin.credential.applicationDefault(),
  projectId: "heval-230bc",
});

/**
 * FCM Relay endpoint.
 * Encrypted envelope'u peer cihaza iletir.
 */
export const relay = functions.onRequest(
  {
    // firebase-adminsdk SA'sı zaten FCM gönderim izinlerine sahip;
    // default compute SA'da `cloudmessaging.messages.create` eksik
    // olduğu için explicit olarak bunu kullanırız.
    serviceAccount: "firebase-adminsdk-fbsvc@heval-230bc.iam.gserviceaccount.com",
  },
  async (req, res) => {
  // Yalnızca POST kabul et
  if (req.method !== "POST") {
    res.status(405).json({ error: "METHOD_NOT_ALLOWED" });
    return;
  }

  try {
    const body = req.body;

    // Zorunlu alanları doğrula
    const peerToken: string | undefined = body.peer_token;
    const priority: string | undefined = body.priority;
    const messageType: string | undefined = body.message_type;
    const protocolVersion: string | undefined = body.protocol_version;
    const senderRole: string | undefined = body.sender_role;
    const timestampMs: string | undefined = body.timestamp_ms;
    const nonce: string | undefined = body.nonce;
    const ciphertext: string | undefined = body.ciphertext;
    const aad: string | undefined = body.aad; // opsiyonel

    if (!peerToken || !messageType || !protocolVersion || !senderRole ||
        !timestampMs) {
      res.status(400).json({ error: "MISSING_REQUIRED_FIELDS" });
      return;
    }

    // PAIRING_ACK plaintext mesajdır — nonce/ciphertext boş olabilir;
    // bunun yerine child_public_key ve child_fcm_token taşır.
    const isPairingAck = messageType === "PAIRING_ACK";

    // Normal E2EE mesajlar için nonce ve ciphertext zorunlu.
    if (!isPairingAck && (!nonce || !ciphertext)) {
      res.status(400).json({ error: "MISSING_REQUIRED_FIELDS" });
      return;
    }

    // FCM data message oluştur (yalnızca encrypted data; notification yok)
    // NOT: FCM 'message_type' anahtarını reserved word olarak işliyor
    // (HTTP v1 API rejects); bu yüzden 'msg_type' adıyla iletiyoruz.
    // Android tarafı da bu anahtarı kullanır (HevalFirebaseMessagingService).
    const dataPayload: Record<string, string> = {
      msg_type: messageType,
      protocol_version: protocolVersion,
      sender_role: senderRole,
      timestamp_ms: timestampMs,
      nonce: nonce || "",
      ciphertext: ciphertext || "",
    };

    // AAD opsiyonel
    if (aad) {
      dataPayload.aad = aad;
    }

    // PAIRING_ACK ek alanları — child_public_key ve child_fcm_token
    if (isPairingAck) {
      const childPublicKey: string | undefined = body.child_public_key;
      const childFcmToken: string | undefined = body.child_fcm_token;
      if (childPublicKey) {
        dataPayload.child_public_key = childPublicKey;
      }
      if (childFcmToken) {
        dataPayload.child_fcm_token = childFcmToken;
      }
    }

    // FCM mesaj yapısı
    const message: admin.messaging.Message = {
      token: peerToken,
      data: dataPayload,
      android: {
        priority: priority === "high" ? "high" : "normal",
        ttl: 24 * 60 * 60 * 1000, // 24 saat (ms)
      },
    };

    // Admin SDK ile gönder
    const messageId = await admin.messaging().send(message);

    // Başarılı — yalnızca kategorik log (Black Box)
    logger.info("FCM relay success", {
      message_type: messageType,
      priority: priority,
      message_id: messageId,
    });

    res.status(200).json({
      success: true,
      message_id: messageId,
    });

  } catch (error: unknown) {
    // Firebase Admin SDK hata kategorileri
    const err = error as { code?: string; message?: string };

    if (err.code) {
      const code = err.code;

      // Token geçersiz — 410 Gone
      if (code === "messaging/registration-token-not-registered" ||
          code === "messaging/invalid-registration-token") {
        logger.warn("FCM relay: invalid token", {
          error_code: code,
        });
        res.status(410).json({ error: "TOKEN_INVALID", code: code });
        return;
      }

      // Kota aşımı — 429
      if (code === "messaging/message-rate-exceeded" ||
          code === "messaging/device-message-rate-exceeded") {
        logger.warn("FCM relay: quota exceeded", {
          error_code: code,
        });
        res.status(429).json({ error: "QUOTA_EXCEEDED", code: code });
        return;
      }

      // Diğer FCM hataları — 500
      logger.error("FCM relay: messaging error", {
        error_code: code,
        error_message: err.message || "unknown",
      });
      res.status(500).json({ error: "FCM_ERROR", code: code, message: err.message || "unknown" });
      return;
    }

    // Beklenmeyen hata — 500
    const errorMessage = error instanceof Error ? error.message : "Unknown error";
    logger.error("FCM relay: unexpected error", {
      error: errorMessage,
    });
    res.status(500).json({ error: "INTERNAL_ERROR" });
  }
});
