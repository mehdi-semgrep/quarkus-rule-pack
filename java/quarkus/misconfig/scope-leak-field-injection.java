import javax.ws.rs.Path;
import javax.inject.Inject;
import javax.enterprise.context.RequestScoped;
import javax.enterprise.context.ApplicationScoped;

// === Vulnerable cases ===

// 1. @Inject in @Path class without scope annotation
@Path("/v1")
class VulnNoScope {
    // ruleid: scope-leak-field-injection
    @Inject
    SomeService service;
}

// 2. @Inject in @Path class with @ApplicationScoped (not @RequestScoped)
@Path("/v2")
@ApplicationScoped
class VulnAppScoped {
    // ruleid: scope-leak-field-injection
    @Inject
    SomeService service;
}

// 3. @Inject in @Path class with @Singleton
@Path("/v3")
@Singleton
class VulnSingleton {
    // ruleid: scope-leak-field-injection
    @Inject
    SomeService service;
}

// === Safe cases ===

// 4. @Inject in @RequestScoped @Path class
@Path("/s1")
@RequestScoped
class SafeRequestScoped {
    // ok: scope-leak-field-injection
    @Inject
    SomeService service;
}

// 5. @Inject in non-@Path class
class SafeNonPath {
    // ok: scope-leak-field-injection
    @Inject
    SomeService service;
}

// 6. No @Inject - just a regular field in @Path class
@Path("/s2")
class SafeNoInject {
    // ok: scope-leak-field-injection
    String name = "test";
}
