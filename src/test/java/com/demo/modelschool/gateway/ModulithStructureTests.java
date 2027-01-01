package com.demo.modelschool.gateway;

import org.junit.jupiter.api.Test;
import org.springframework.modulith.core.ApplicationModules;

class ModulithStructureTests {

    @Test
    void verifiesStrictModularStructure() {
        ApplicationModules.of(ModelschoolGatewayApplication.class).verify();
    }
}
