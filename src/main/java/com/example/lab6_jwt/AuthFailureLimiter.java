package com.example.lab6_jwt;

import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;

@Component
public class AuthFailureLimiter {
    private static final Logger log = LoggerFactory.getLogger(AuthFailureLimiter.class);

    private final int maxFailures;
    private final long windowSeconds;
    private final long blockSeconds;

    private final ConcurrentMap<String, Failures> failures = new ConcurrentHashMap<>();

    public AuthFailureLimiter(
            @Value("${app.security.max-failures:5}") int maxFailures,
            @Value("${app.security.window-seconds:300}") long windowSeconds,
            @Value("${app.security.block-seconds:900}") long blockSeconds) {

        this.maxFailures = maxFailures;
        this.windowSeconds = windowSeconds;
        this.blockSeconds = blockSeconds;
    }

    public String clientIp(HttpServletRequest request){
        String ip = request.getRemoteAddr();
        return ip == null || ip.isBlank() ? "unknown" : ip;
    }

    public boolean isBlocked(String ip){
        cleanup();
        Failures f = failures.get(ip);
        if (f == null){
            return false;
        }

        Instant now = Instant.now();
        return f.blockedUntil != null && f.blockedUntil.isAfter(now);
    }

    public void recordFailure(String ip) {
        cleanup();
        Instant now = Instant.now();

        failures.compute(ip, (key, old) -> {
            Failures state = old;

            if (state == null) {
                state = new Failures(now);
            } else if (state.isWindowExpired(now, windowSeconds)
                    && (state.blockedUntil == null || !state.blockedUntil.isAfter(now))) {
                // Вікно минуло й блокування вже не активне — починаємо нове вікно.
                state = new Failures(now);
            }

            state.count++;
            state.lastFailure = now;

            if (state.count >= maxFailures) {
                state.blockedUntil = now.plusSeconds(blockSeconds);
                log.warn("Auth failures limit exceeded: ip={} count={} blockSeconds={}",
                        ip, state.count, blockSeconds);
            } else {
                log.debug("Auth failure recorded: ip={} count={}", ip, state.count);
            }
            return state;
        });
    }

    public void clear(String ip) {
        failures.remove(ip);
        log.debug("Auth failures cleared: ip={}", ip);
    }


    private void cleanup() {
        Instant now = Instant.now();
        failures.entrySet().removeIf(e -> e.getValue().isExpired(now, windowSeconds));
    }

    private static final class Failures {
        private final Instant windowStart;
        private Instant lastFailure;
        private int count;
        private Instant blockedUntil;

        private Failures(Instant now) {
            this.windowStart = now;
            this.lastFailure = now;
        }

        private boolean isWindowExpired(Instant now, long windowSeconds) {
            return !now.isBefore(windowStart.plusSeconds(windowSeconds));
        }

        private boolean isExpired(Instant now, long windowSeconds) {
            return isWindowExpired(now, windowSeconds)
                    && (blockedUntil == null || !blockedUntil.isAfter(now));
        }
    }

}
