package com.cbuae.keycloak.radiusotp;

import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import java.util.Map;
import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.Authenticator;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;

public class RadiusOtpAuthenticator implements Authenticator {

    private static final Logger LOG = Logger.getLogger(RadiusOtpAuthenticator.class);

    private static final String FORM_TEMPLATE = "radius-otp.ftl";

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        if (context.getUser() == null) {
            context.failure(AuthenticationFlowError.UNKNOWN_USER);
            return;
        }

        Response challenge = context.form()
            .setAttribute("otpLabel", "One-time password")
            .createForm(FORM_TEMPLATE);
        context.challenge(challenge);
    }

    @Override
    public void action(AuthenticationFlowContext context) {
        MultivaluedMap<String, String> formData = context.getHttpRequest().getDecodedFormParameters();
        String otp = trimToNull(formData.getFirst("otp"));

        if (otp == null) {
            Response challenge = context.form()
                .setError("radiusOtpMissing")
                .setAttribute("otpLabel", "One-time password")
                .createForm(FORM_TEMPLATE);
            context.failureChallenge(AuthenticationFlowError.INVALID_CREDENTIALS, challenge);
            return;
        }

        RadiusRuntimeConfig config;
        try {
            config = RadiusRuntimeConfig.fromAuthenticatorConfig(context);
        } catch (IllegalArgumentException e) {
            LOG.error("RADIUS OTP authenticator misconfiguration", e);
            context.failure(AuthenticationFlowError.INTERNAL_ERROR);
            return;
        }

        String username = resolveRadiusUsername(context.getUser(), config.usernameAttribute());
        if (username == null) {
            LOG.warnf("User %s has no usable username for RADIUS", context.getUser().getId());
            context.failure(AuthenticationFlowError.INVALID_USER);
            return;
        }

        RadiusClient radiusClient = new RadiusClient(config);
        RadiusClient.Result result;
        try {
            result = radiusClient.authenticate(username, otp);
        } catch (Exception e) {
            LOG.warnf(e, "RADIUS OTP authentication failed due to technical error for user %s", context.getUser().getUsername());
            context.failure(AuthenticationFlowError.INTERNAL_ERROR);
            return;
        }

        if (result.accepted()) {
            context.success();
            return;
        }

        Response challenge = context.form()
            .setError("radiusOtpInvalid")
            .setAttribute("otpLabel", "One-time password")
            .createForm(FORM_TEMPLATE);
        context.failureChallenge(AuthenticationFlowError.INVALID_CREDENTIALS, challenge);
    }

    @Override
    public boolean requiresUser() {
        return true;
    }

    @Override
    public boolean configuredFor(KeycloakSession session, RealmModel realm, UserModel user) {
        return true;
    }

    @Override
    public void setRequiredActions(KeycloakSession session, RealmModel realm, UserModel user) {
        // No required actions
    }

    @Override
    public void close() {
        // No-op
    }

    private static String resolveRadiusUsername(UserModel user, String usernameAttribute) {
        if (usernameAttribute != null && !usernameAttribute.isBlank()) {
            String mapped = trimToNull(user.getFirstAttribute(usernameAttribute));
            if (mapped != null) {
                return mapped;
            }
        }

        String username = trimToNull(user.getUsername());
        if (username != null) {
            return username;
        }

        return trimToNull(user.getEmail());
    }

    private static String trimToNull(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }

    record RadiusRuntimeConfig(
        String host,
        int port,
        String sharedSecret,
        int timeoutMs,
        int retries,
        String usernameAttribute,
        String nasIdentifier
    ) {
        static RadiusRuntimeConfig fromAuthenticatorConfig(AuthenticationFlowContext context) {
            if (context.getAuthenticatorConfig() == null || context.getAuthenticatorConfig().getConfig() == null) {
                throw new IllegalArgumentException("Authenticator config is missing");
            }

            Map<String, String> cfg = context.getAuthenticatorConfig().getConfig();
            String host = trimToNull(cfg.get(RadiusOtpAuthenticatorFactory.CFG_RADIUS_HOST));
            String secret = trimToNull(cfg.get(RadiusOtpAuthenticatorFactory.CFG_SHARED_SECRET));
            if (host == null || secret == null) {
                throw new IllegalArgumentException("radiusHost/sharedSecret must be configured");
            }

            int port = parseInt(cfg.get(RadiusOtpAuthenticatorFactory.CFG_RADIUS_PORT), 1812);
            int timeout = parseInt(cfg.get(RadiusOtpAuthenticatorFactory.CFG_TIMEOUT_MS), 3000);
            int retries = parseInt(cfg.get(RadiusOtpAuthenticatorFactory.CFG_RETRIES), 1);
            String usernameAttribute = trimToNull(cfg.get(RadiusOtpAuthenticatorFactory.CFG_USERNAME_ATTRIBUTE));
            String nasIdentifier = trimToNull(cfg.get(RadiusOtpAuthenticatorFactory.CFG_NAS_IDENTIFIER));

            if (port < 1 || port > 65535) {
                throw new IllegalArgumentException("radiusPort must be 1-65535");
            }
            if (timeout < 200) {
                throw new IllegalArgumentException("timeoutMs must be >= 200");
            }
            if (retries < 0 || retries > 10) {
                throw new IllegalArgumentException("retries must be 0-10");
            }

            return new RadiusRuntimeConfig(host, port, secret, timeout, retries, usernameAttribute, nasIdentifier);
        }

        private static int parseInt(String value, int defaultValue) {
            String parsed = trimToNull(value);
            if (parsed == null) {
                return defaultValue;
            }
            try {
                return Integer.parseInt(parsed);
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("Invalid numeric configuration value: " + parsed, e);
            }
        }
    }
}
