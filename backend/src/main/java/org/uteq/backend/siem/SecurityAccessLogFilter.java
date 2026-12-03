package org.uteq.backend.siem;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;
import org.uteq.backend.service.JwtService;

import java.io.IOException;

/**
 * Registra cada petición a /api/** (método, ruta, estado HTTP, IP, usuario del JWT).
 * Corre ANTES de Spring Security para ver también los 401/403, que es justo lo que
 * interesa a un SIEM (intentos fallidos, escaneos, ráfagas de peticiones).
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 10)
public class SecurityAccessLogFilter extends OncePerRequestFilter {

    private final SecurityEventLogger events;
    private final JwtService jwtService;

    public SecurityAccessLogFilter(SecurityEventLogger events, JwtService jwtService) {
        this.events = events;
        this.jwtService = jwtService;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String uri = request.getRequestURI();
        return uri == null || !uri.startsWith("/api/") || "OPTIONS".equalsIgnoreCase(request.getMethod());
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain chain) throws ServletException, IOException {
        long inicio = System.nanoTime();
        boolean fallo = false;
        try {
            chain.doFilter(request, response);
        } catch (IOException | ServletException | RuntimeException e) {
            // Si la peticion termina en excepcion, el contenedor fija el estado de error DESPUES de este
            // filtro: response.getStatus() aun diria 200. Se registra como 500.
            fallo = true;
            throw e;
        } finally {
            long ms = (System.nanoTime() - inicio) / 1_000_000;
            int estado = response.getStatus();
            if (fallo && estado < 400) estado = 500;
            events.http(request.getMethod(), request.getRequestURI(), request.getQueryString(),
                    estado, ms, SecurityEventLogger.clientIp(request), usuario(request));
        }
    }

    /** Usuario del JWT si viene y es válido; null en cualquier otro caso. */
    private String usuario(HttpServletRequest request) {
        String h = request.getHeader("Authorization");
        if (h == null || !h.startsWith("Bearer ")) return null;
        try {
            return jwtService.extractUsername(h.substring(7));
        } catch (Exception e) {
            return null;
        }
    }
}
