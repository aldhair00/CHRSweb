package org.uteq.backend.siem;

import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Instant;
import java.time.temporal.ChronoUnit;

/**
 * Escribe eventos de seguridad en formato JSON Lines (un objeto JSON por línea)
 * en el archivo que lee el módulo SIEM.
 *
 * Reglas de diseño:
 *  - Nunca registra contraseñas ni cuerpos de petición.
 *  - Todo texto externo se escapa y se trunca (evita inyección de logs).
 *  - Un fallo al escribir NUNCA debe romper el login ni la petición.
 */
@Component
public class SecurityEventLogger {

    private static final Logger log = LoggerFactory.getLogger(SecurityEventLogger.class);

    private final Path file;
    private final Object lock = new Object();
    private boolean advertido = false;

    public SecurityEventLogger(@Value("${siem.log.path:./logs/security-events.jsonl}") String path) {
        this.file = Path.of(path);
        try {
            Path parent = file.toAbsolutePath().getParent();
            if (parent != null) Files.createDirectories(parent);
        } catch (IOException e) {
            log.warn("[SIEM] No se pudo crear el directorio de eventos: {}", e.getMessage());
        }
    }

    /** Evento de autenticación: event = login | logout; result = success | fail. */
    public void auth(String event, String result, String reason,
                     String user, String ip, String userAgent) {
        StringBuilder sb = inicio("auth", event);
        texto(sb, "result", result, 20);
        texto(sb, "reason", reason, 40);
        texto(sb, "user", user, 100);
        texto(sb, "ip", ip, 64);
        texto(sb, "ua", userAgent, 200);
        escribir(sb);
    }

    /** Petición HTTP a /api/**. */
    public void http(String method, String path, String query, int status,
                     long ms, String ip, String user) {
        StringBuilder sb = inicio("web", "http");
        texto(sb, "method", method, 10);
        texto(sb, "path", path, 300);
        texto(sb, "query", query, 200);
        numero(sb, "status", status);
        numero(sb, "ms", ms);
        texto(sb, "ip", ip, 64);
        texto(sb, "user", user, 100);
        escribir(sb);
    }

    /** IP del cliente: misma lógica que LoginAuditServiceImpl (primer valor de X-Forwarded-For o remoteAddr). */
    public static String clientIp(HttpServletRequest request) {
        String xff = request.getHeader("X-Forwarded-For");
        String ip = (xff != null && !xff.isBlank()) ? xff.split(",")[0].trim() : request.getRemoteAddr();
        if (ip == null) return null;
        if ("0:0:0:0:0:0:0:1".equals(ip)) return "::1";
        int colons = ip.length() - ip.replace(":", "").length();
        if (colons == 1 && ip.contains(".")) ip = ip.substring(0, ip.indexOf(':'));
        return ip;
    }

    // ─── Construcción de JSON a mano (sin dependencias) ─────────────────

    private static StringBuilder inicio(String source, String event) {
        StringBuilder sb = new StringBuilder(256);
        sb.append("{\"ts\":\"").append(Instant.now().truncatedTo(ChronoUnit.MILLIS)).append('"');
        sb.append(",\"source\":\"").append(source).append('"');
        sb.append(",\"event\":\"").append(event).append('"');
        return sb;
    }

    private static void texto(StringBuilder sb, String clave, String valor, int max) {
        if (valor == null) return;
        if (valor.length() > max) valor = valor.substring(0, max);
        sb.append(",\"").append(clave).append("\":\"");
        for (int i = 0; i < valor.length(); i++) {
            char c = valor.charAt(i);
            switch (c) {
                case '"'  -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) sb.append(String.format("\\u%04x", (int) c));
                    else sb.append(c);
                }
            }
        }
        sb.append('"');
    }

    private static void numero(StringBuilder sb, String clave, long valor) {
        sb.append(",\"").append(clave).append("\":").append(valor);
    }

    private void escribir(StringBuilder sb) {
        sb.append("}\n");
        try {
            synchronized (lock) {
                Files.writeString(file, sb.toString(), StandardCharsets.UTF_8,
                        StandardOpenOption.CREATE, StandardOpenOption.APPEND);
            }
        } catch (IOException e) {
            if (!advertido) {
                advertido = true;
                log.warn("[SIEM] No se pudo escribir el evento ({}). No se repetirá este aviso.", e.getMessage());
            }
        }
    }
}
