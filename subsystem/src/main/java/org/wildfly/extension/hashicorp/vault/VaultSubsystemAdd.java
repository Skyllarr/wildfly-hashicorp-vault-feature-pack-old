/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package org.wildfly.extension.hashicorp.vault;

import org.jboss.as.controller.AbstractAddStepHandler;

public class VaultSubsystemAdd extends AbstractAddStepHandler {
    
    public static final VaultSubsystemAdd INSTANCE = new VaultSubsystemAdd();
    
    private VaultSubsystemAdd() {
        // TODDO: add capability
        //super(VaultSubsystemDefinition.VAULT_CAPABILITY);
    }
}