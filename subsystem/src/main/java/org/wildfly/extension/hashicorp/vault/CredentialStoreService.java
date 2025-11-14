package org.wildfly.extension.hashicorp.vault;

import org.jboss.msc.Service;
import org.jboss.msc.service.StartContext;
import org.jboss.msc.service.StartException;
import org.jboss.msc.service.StopContext;
import org.wildfly.security.credential.store.CredentialStoreSpi;

/**
 * Service that manages the lifecycle of a HashiCorp Vault credential store.
 */
public class CredentialStoreService implements Service {
    
    private final CredentialStoreSpi credentialStore;
    
    public CredentialStoreService(CredentialStoreSpi credentialStore) {
        this.credentialStore = credentialStore;
    }
    
    @Override
    public void start(StartContext context) throws StartException {
    }
    
    @Override
    public void stop(StopContext context) {
        if (credentialStore != null) {
            try {
                credentialStore.flush();
            } catch (Exception e) {
                context.asynchronous();
                try {
                } finally {
                    context.complete();
                }
            }
        }
    }
    
    /**
     * Get the credential store managed by this service.
     * 
     * @return the credential store
     */
    public CredentialStoreSpi getCredentialStore() {
        return credentialStore;
    }
}

