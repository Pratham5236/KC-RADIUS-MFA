package com.cbuae.keycloak.radiusotp;

import java.util.List;
import org.keycloak.Config;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.AuthenticatorFactory;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;

public class RadiusOtpAuthenticatorFactory implements AuthenticatorFactory {

    public static final String PROVIDER_ID = "radius-otp-authenticator";

    static final String CFG_RADIUS_HOST = "radiusHost";
    static final String CFG_RADIUS_PORT = "radiusPort";
    static final String CFG_SHARED_SECRET = "sharedSecret";
    static final String CFG_TIMEOUT_MS = "timeoutMs";
    static final String CFG_RETRIES = "retries";
    static final String CFG_USERNAME_ATTRIBUTE = "usernameAttribute";
    static final String CFG_NAS_IDENTIFIER = "nasIdentifier";

    private static final List<ProviderConfigProperty> CONFIG_PROPERTIES =
        List.of(
            config(
                CFG_RADIUS_HOST,
                "RADIUS Host",
                "FortiAuthenticator RADIUS server hostname or IP",
                ProviderConfigProperty.STRING_TYPE,
                null
            ),
            config(
                CFG_RADIUS_PORT,
                "RADIUS Port",
                "RADIUS authentication port",
                ProviderConfigProperty.STRING_TYPE,
                "1812"
            ),
            config(
                CFG_SHARED_SECRET,
                "RADIUS Shared Secret",
                "Shared secret configured for this RADIUS client",
                ProviderConfigProperty.PASSWORD,
                null
            ),
            config(
                CFG_TIMEOUT_MS,
                "Timeout (ms)",
                "UDP socket timeout per attempt",
                ProviderConfigProperty.STRING_TYPE,
                "3000"
            ),
            config(
                CFG_RETRIES,
                "Retries",
                "Number of retry attempts after timeout",
                ProviderConfigProperty.STRING_TYPE,
                "1"
            ),
            config(
                CFG_USERNAME_ATTRIBUTE,
                "Username Attribute",
                "Optional user attribute to send instead of username",
                ProviderConfigProperty.STRING_TYPE,
                ""
            ),
            config(
                CFG_NAS_IDENTIFIER,
                "NAS Identifier",
                "Optional NAS-Identifier attribute sent to RADIUS",
                ProviderConfigProperty.STRING_TYPE,
                "keycloak"
            )
        );

    private static final RadiusOtpAuthenticator SINGLETON =
        new RadiusOtpAuthenticator();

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
        return "Prompts for OTP and validates it against an external RADIUS server (OTP-only policy).";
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
        // No global init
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

    private static ProviderConfigProperty config(
        String name,
        String label,
        String helpText,
        String type,
        String defaultValue
    ) {
        ProviderConfigProperty p = new ProviderConfigProperty();
        p.setName(name);
        p.setLabel(label);
        p.setHelpText(helpText);
        p.setType(type);
        p.setDefaultValue(defaultValue);
        return p;
    }
}
