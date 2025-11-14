package org.wildfly.extension.hashicorp.vault;

import org.jboss.as.controller.AbstractAddStepHandler;
import org.jboss.as.controller.AbstractRemoveStepHandler;
import org.jboss.as.controller.AttributeDefinition;
import org.jboss.as.controller.OperationContext;
import org.jboss.as.controller.OperationFailedException;
import org.jboss.as.controller.PathElement;
import org.jboss.as.controller.ReloadRequiredWriteAttributeHandler;
import org.jboss.as.controller.SimpleAttributeDefinition;
import org.jboss.as.controller.SimpleAttributeDefinitionBuilder;
import org.jboss.as.controller.SimpleResourceDefinition;
import org.jboss.as.controller.capability.RuntimeCapability;
import org.jboss.as.controller.descriptions.NonResolvingResourceDescriptionResolver;
import org.jboss.as.controller.registry.AttributeAccess;
import org.jboss.as.controller.registry.ManagementResourceRegistration;
import org.jboss.as.controller.registry.OperationEntry;
import org.jboss.dmr.ModelNode;
import org.jboss.dmr.ModelType;
import org.jboss.msc.service.ServiceBuilder;
import org.jboss.msc.service.ServiceName;
import org.wildfly.security.auth.server.IdentityCredentials;
import org.wildfly.security.credential.PasswordCredential;
import org.wildfly.security.credential.store.CredentialStore;
import org.wildfly.security.credential.store.CredentialStoreException;
import org.wildfly.security.credential.store.UnsupportedCredentialTypeException;
import org.wildfly.security.hashicorp.vault.HashicorpVaultCredentialStore;
import org.wildfly.security.password.PasswordFactory;
import org.wildfly.security.password.WildFlyElytronPasswordProvider;
import org.wildfly.security.password.interfaces.ClearPassword;
import org.wildfly.security.password.spec.ClearPasswordSpec;

import java.security.NoSuchAlgorithmException;
import java.security.Provider;
import java.security.spec.InvalidKeySpecException;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.jboss.as.controller.security.CredentialReference.CREDENTIAL_STORE_CAPABILITY;

public class CredentialStoreDefinition extends SimpleResourceDefinition {

    static final String HOST_ADDRESS="host-address";
    static final String NAMESPACE="namespace";
    static final String TRUSTSTORE_PATH="truststore-path";
    static final String KEYSTORE_PATH="keystore-path";
    static final String KEYSTORE_PASSWORD ="truststore-password";
    static final String TOKEN="token";
    static final String CREDENTIAL_STORE="credential-store";

    protected static final SimpleAttributeDefinition HOST_NAME_DEF =
            new SimpleAttributeDefinitionBuilder(HOST_ADDRESS, ModelType.STRING)
                    .setRequired(true)
                    .setAllowExpression(true)
                    .setXmlName(HOST_ADDRESS)
                    .setFlags(AttributeAccess.Flag.RESTART_ALL_SERVICES)
                    .build();

    protected static final SimpleAttributeDefinition NAMESPACE_DEF =
            new SimpleAttributeDefinitionBuilder(NAMESPACE, ModelType.STRING)
                    .setRequired(false)
                    .setAllowExpression(true)
                    .setXmlName(NAMESPACE)
                    .setFlags(AttributeAccess.Flag.RESTART_ALL_SERVICES)
                    .build();

    protected static final SimpleAttributeDefinition TRUSTSTORE_PATH_DEF =
            new SimpleAttributeDefinitionBuilder(TRUSTSTORE_PATH, ModelType.STRING)
                    .setRequired(false)
                    .setAllowExpression(true)
                    .setXmlName(TRUSTSTORE_PATH)
                    .setFlags(AttributeAccess.Flag.RESTART_ALL_SERVICES)
                    .build();

    protected static final SimpleAttributeDefinition KEYSTORE_PATH_DEF =
            new SimpleAttributeDefinitionBuilder(KEYSTORE_PATH, ModelType.STRING)
                    .setRequired(false)
                    .setAllowExpression(true)
                    .setXmlName(KEYSTORE_PATH)
                    .setFlags(AttributeAccess.Flag.RESTART_ALL_SERVICES)
                    .build();

    protected static final SimpleAttributeDefinition TRUSTSTORE_PASSWORD_DEF =
            new SimpleAttributeDefinitionBuilder(KEYSTORE_PASSWORD, ModelType.STRING)
                    .setRequired(false)
                    .setAllowExpression(true)
                    .setXmlName(KEYSTORE_PASSWORD)
                    .setFlags(AttributeAccess.Flag.RESTART_ALL_SERVICES)
                    .build();

    protected static final SimpleAttributeDefinition TOKEN_DEF =
            new SimpleAttributeDefinitionBuilder(TOKEN, ModelType.STRING)
                    .setRequired(false)
                    .setAllowExpression(true)
                    .setXmlName(TOKEN)
                    .setFlags(AttributeAccess.Flag.RESTART_ALL_SERVICES)
                    .build();

    public static final Collection<AttributeDefinition> ATTRIBUTES = List.of(HOST_NAME_DEF, NAMESPACE_DEF,
            TRUSTSTORE_PATH_DEF, KEYSTORE_PATH_DEF, TRUSTSTORE_PASSWORD_DEF, TOKEN_DEF);

    static final RuntimeCapability<Void> CREDENTIAL_STORE_RUNTIME_CAPABILITY =  RuntimeCapability
            .Builder.of(CREDENTIAL_STORE_CAPABILITY, true, CredentialStore.class)
            .build();

    public CredentialStoreDefinition() {
        super(new Parameters(PathElement.pathElement("credential-store", PathElement.WILDCARD_VALUE), NonResolvingResourceDescriptionResolver.INSTANCE)
                .setAddHandler(ADD_HANDLER)
                .setRemoveHandler(REMOVE_HANDLER)
                .setAddRestartLevel(OperationEntry.Flag.RESTART_RESOURCE_SERVICES)
                .setRemoveRestartLevel(OperationEntry.Flag.RESTART_RESOURCE_SERVICES)
                .setCapabilities(CREDENTIAL_STORE_RUNTIME_CAPABILITY));
    }

    @Override
    public void registerAttributes(ManagementResourceRegistration resourceRegistration) {
        for (AttributeDefinition attr : ATTRIBUTES) {
            resourceRegistration.registerReadWriteAttribute(attr, null, new ReloadRequiredWriteAttributeHandler(attr));
        }
    }

    private static AbstractAddStepHandler ADD_HANDLER = new AbstractAddStepHandler(){

        @Override
        protected void populateModel(ModelNode operation, ModelNode model) throws OperationFailedException {
            for (AttributeDefinition attr : ATTRIBUTES) {
                attr.validateAndSet(operation, model);
            }
        }
        
        @Override
        protected void performRuntime(OperationContext context, ModelNode operation, ModelNode model) throws OperationFailedException {
            final String name = context.getCurrentAddressValue();

            final ModelNode hostnameNode = HOST_NAME_DEF.resolveModelAttribute(context, model);
            final ModelNode namespaceNode = NAMESPACE_DEF.resolveModelAttribute(context, model);
            final ModelNode truststorePathNode = TRUSTSTORE_PATH_DEF.resolveModelAttribute(context, model);
            final ModelNode keystorePathNode = KEYSTORE_PATH_DEF.resolveModelAttribute(context, model);
            final ModelNode keystorePasswordNode = TRUSTSTORE_PASSWORD_DEF.resolveModelAttribute(context, model);
            final ModelNode tokenNode = TOKEN_DEF.resolveModelAttribute(context, model);

            HashicorpVaultCredentialStore credentialStore = new HashicorpVaultCredentialStore();
            Map<String, String> attributes = new HashMap<>();

            if (hostnameNode.isDefined()) {
                attributes.put("host-address", hostnameNode.asString());
            }
            if (namespaceNode.isDefined()) {
                attributes.put("namespace", namespaceNode.asString());
            }
            if (truststorePathNode.isDefined()) {
                attributes.put("trust-store-path", truststorePathNode.asString());
            }
            if (keystorePathNode.isDefined()) {
                attributes.put("key-store-path", keystorePathNode.asString());
            }
            if (keystorePasswordNode.isDefined()) {
                attributes.put("key-store-pass", keystorePasswordNode.asString());
            }
            
            final String token = tokenNode.isDefined() ? tokenNode.asString() : null;
            
            try {
                CredentialStore.CredentialSourceProtectionParameter protectionParameter;
                if (token != null) {
                    protectionParameter = new CredentialStore.CredentialSourceProtectionParameter(
                        IdentityCredentials.NONE.withCredential(createCredentialFromPassword(token))
                    );
                } else {
                    protectionParameter = new CredentialStore.CredentialSourceProtectionParameter(
                        IdentityCredentials.NONE
                    );
                }
                
                credentialStore.initialize(
                    attributes, 
                    protectionParameter, 
                    new Provider[]{WildFlyElytronPasswordProvider.getInstance()}
                );

                ServiceName serviceName = CREDENTIAL_STORE_RUNTIME_CAPABILITY.getCapabilityServiceName(name);
                ServiceBuilder<?> serviceBuilder = context.getServiceTarget()
                        .addService(serviceName);
                serviceBuilder.setInstance(new CredentialStoreService(credentialStore));
                serviceBuilder.install();
                
            } catch (CredentialStoreException e) {
                throw new OperationFailedException("Failed to initialize HashiCorp Vault credential store: " + e.getMessage(), e);
            }
        }
    };

    private static PasswordCredential createCredentialFromPassword(String password) throws UnsupportedCredentialTypeException {
        try {
            PasswordFactory passwordFactory = PasswordFactory.getInstance(ClearPassword.ALGORITHM_CLEAR, WildFlyElytronPasswordProvider.getInstance());
            return new PasswordCredential(passwordFactory.generatePassword(new ClearPasswordSpec(password.toCharArray())));
        } catch (NoSuchAlgorithmException | InvalidKeySpecException e) {
            throw new UnsupportedCredentialTypeException(e);
        }
    }

    private static AbstractRemoveStepHandler REMOVE_HANDLER = new AbstractRemoveStepHandler() {
        @Override
        protected void performRuntime(OperationContext context, ModelNode operation, ModelNode model) throws OperationFailedException {
            final String name = context.getCurrentAddressValue();
            ServiceName serviceName = CREDENTIAL_STORE_RUNTIME_CAPABILITY.getCapabilityServiceName(name);
            context.removeService(serviceName);
        }
    };
}
