package com.cbuae.keycloak.radiusotp;

import java.util.List;
import org.keycloak.Config;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.AuthenticatorFactory;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;
import org.jboss.logging.Logger;

public class RadiusOtpAuthenticatorFactory implements AuthenticatorFactory {

    public static final String PROVIDER_ID = "radius-otp-authenticator";

    static final String CFG_RADIUS_HOST = "radiusHost";
    static final String CFG_RADIUS_PORT = "radiusPort";
    static final String CFG_SHARED_SECRET = "sharedSecret";
    static final String CFG_TIMEOUT_MS = "timeoutMs";
    static final String CFG_RETRIES = "retries";
    static final String CFG_USERNAME_ATTRIBUTE = "usernameAttribute";
    static final String CFG_NAS_IDENTIFIER = "nasIdentifier";

    private static final String ENV_PREFIX = "KC_RADIUS_OTP_";
    private static final Logger LOG = Logger.getLogger(RadiusOtpAuthenticatorFactory.class);

    private static final List<ProviderConfigProperty> CONFIG_PROPERTIES =
        List.of(
            configEnvDefault(
                CFG_RADIUS_HOST,
                "RADIUS Host",
                "FortiAuthenticator RADIUS server hostname or IP",
                ProviderConfigProperty.STRING_TYPE,
                "RADIUS_HOST"
            ),
            configEnvDefault(
                CFG_RADIUS_PORT,
                "RADIUS Port",
                "RADIUS authentication port",
                ProviderConfigProperty.STRING_TYPE,
                "RADIUS_PORT"
            ),
            configEnvDefault(
                CFG_SHARED_SECRET,
                "RADIUS Shared Secret",
                "Shared secret configured for this RADIUS client",
                ProviderConfigProperty.PASSWORD,
                "SHARED_SECRET"
            ),
            configEnvDefault(
                CFG_TIMEOUT_MS,
                "Timeout (ms)",
                "UDP socket timeout per attempt",
                ProviderConfigProperty.STRING_TYPE,
                "TIMEOUT_MS"
            ),
            configEnvDefault(
                CFG_RETRIES,
                "Retries",
                "Number of retry attempts after timeout",
                ProviderConfigProperty.STRING_TYPE,
                "RETRIES"
            ),
            configEnvDefault(
                CFG_USERNAME_ATTRIBUTE,
                "Username Attribute",
                "Optional user attribute to send instead of username",
                ProviderConfigProperty.STRING_TYPE,
                "USERNAME_ATTRIBUTE"
            ),
            configEnvDefault(
                CFG_NAS_IDENTIFIER,
                "NAS Identifier",
                "Optional NAS-Identifier attribute sent to RADIUS",
                ProviderConfigProperty.STRING_TYPE,
                "NAS_IDENTIFIER"
            )
        );

    private static final RadiusOtpAuthenticator SINGLETON = new RadiusOtpAuthenticator();

    @Override
    public String getDisplayType() {
        return "RADIUS OTP (Forti OTP-only)";
    }

    @Override
    public String getReferenceCategory() {
        return "radius-otp";
    }

    @Override
    public boolean isConfigurable() {
        return true;
    }

    @Override
    public AuthenticationExecutionModel.Requirement[] getRequirementChoices() {
        return new AuthenticationExecutionModel.Requirement[] {
            AuthenticationExecutionModel.Requirement.REQUIRED,
            AuthenticationExecutionModel.Requirement.DISABLED,
        };
    }

    @Override
    public boolean isUserSetupAllowed() {
        return false;
    }

    @Override
    public String getHelpText() {
        return "Prompts for OTP and validates it against an external RADIUS server. "
             + "Environment variables KC_RADIUS_OTP_* are used as defaults.";
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return CONFIG_PROPERTIES;
    }

    @Override
    public Authenticator create(KeycloakSession session) {
        return SINGLETON;
    }

    @Override
    public void init(Config.Scope config) {
        // No-op
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
        // No-op
    }

    @Override
    public void close() {
        // No-op
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    /**
     * Creates a config property that pulls its default value from an environment variable.
     * The UI will pre-populate with this value when adding the step to a flow.
     */
    private static ProviderConfigProperty configEnvDefault(
        String name,
        String label,
        String helpText,
        String type,
        String envSuffix
    ) {
        String envVar = ENV_PREFIX + envSuffix;
        String envValue = System.getenv(envVar);
        
        // Use env var as default, otherwise hardcoded fallback
        String defaultValue = envValue != null ? envValue : getHardcodedDefault(name);
        
        if (envValue != null) {
            LOG.infof("Using environment variable %s as default for %s", envVar, name);
        }

        ProviderConfigProperty p = new ProviderConfigProperty();
        p.setName(name);
        p.setLabel(label);
        p.setHelpText(helpText + (envValue != null ? " (default from " + envVar + ")" : ""));
        p.setType(type);
        p.setDefaultValue(defaultValue);
        return p;
    }

    private static String getHardcodedDefault(String configKey) {
        return switch (configKey) {
            case CFG_RADIUS_PORT -> "1812";
            case CFG_TIMEOUT_MS -> "3000";
            case CFG_RETRIES -> "1";
            case CFG_NAS_IDENTIFIER -> "keycloak";
            case CFG_USERNAME_ATTRIBUTE -> "";
            default -> null;
        };
    }
}