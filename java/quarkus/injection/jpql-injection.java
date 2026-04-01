import javax.ws.rs.Path;
import javax.ws.rs.GET;
import javax.ws.rs.QueryParam;
import javax.ws.rs.core.Response;
import org.jboss.resteasy.reactive.RestQuery;
import io.vertx.ext.web.RoutingContext;

// === Vulnerable cases ===

// 1. @QueryParam -> EntityManager.createQuery()
@Path("/v1")
class VulnQueryParamEM {
    @GET
    public Response search(@QueryParam("name") String name) {
        // ruleid: jpql-injection
        em.createQuery("SELECT u FROM User u WHERE u.name = '" + name + "'");
        return null;
    }
}

// 2. @RestQuery -> createNativeQuery()
@Path("/v2")
class VulnRestQueryNative {
    @GET
    public Response search(@RestQuery String filter) {
        // ruleid: jpql-injection
        em.createNativeQuery("SELECT * FROM users WHERE status = " + filter);
        return null;
    }
}

// 3. RoutingContext -> Session.createQuery()
class VulnRoutingCtxSession {
    void handle(RoutingContext ctx) {
        String input = ctx.request().getParam("q");
        // ruleid: jpql-injection
        session.createQuery("FROM User WHERE name = " + input);
    }
}

// === Safe cases ===

// 4. Parameterized query with string literal
@Path("/s1")
class SafeParameterized {
    @GET
    public Response search(@QueryParam("name") String name) {
        // ok: jpql-injection
        em.createQuery("SELECT u FROM User u WHERE u.name = :name");
        return null;
    }
}

// 5. Integer.parseInt sanitizer
@Path("/s2")
class SafeParsed {
    @GET
    public Response search(@QueryParam("id") String id) {
        int safeId = Integer.parseInt(id);
        // ok: jpql-injection
        em.createQuery("SELECT u FROM User u WHERE u.id = " + safeId);
        return null;
    }
}

// 6. Non-Quarkus context
class SafeNonQuarkus {
    void doStuff() {
        String q = "FROM User";
        // ok: jpql-injection
        em.createQuery(q);
    }
}
