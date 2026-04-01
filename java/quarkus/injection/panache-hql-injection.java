import javax.ws.rs.Path;
import javax.ws.rs.GET;
import javax.ws.rs.POST;
import javax.ws.rs.QueryParam;
import javax.ws.rs.PathParam;
import javax.ws.rs.FormParam;
import javax.ws.rs.core.Response;
import org.jboss.resteasy.reactive.RestQuery;
import io.vertx.ext.web.RoutingContext;

// === Vulnerable cases ===

// 1. @QueryParam source -> Entity.find() sink via string concat
@Path("/v1")
class VulnQueryParam {
    @GET
    public Response search(@QueryParam("q") String query) {
        // ruleid: panache-hql-injection
        Person.find("name = " + query);
        return null;
    }
}

// 2. @RestQuery source -> Entity.list() sink via string concat
@Path("/v2")
class VulnRestQuery {
    @GET
    public Response list(@RestQuery String filter) {
        // ruleid: panache-hql-injection
        Person.list("status = " + filter);
        return null;
    }
}

// 3. RoutingContext source -> Entity.find() sink via string concat
class VulnRoutingCtx {
    void handle(RoutingContext ctx) {
        String input = ctx.request().getParam("q");
        // ruleid: panache-hql-injection
        Person.find("name = " + input);
    }
}

// === Safe cases ===

// 4. Parameterized query - first arg is a string literal
@Path("/s1")
class SafeParameterized {
    @GET
    public Response search(@QueryParam("q") String query) {
        // ok: panache-hql-injection
        Person.find("name = ?1", query);
        return null;
    }
}

// 5. Named parameters via Parameters.with()
@Path("/s2")
class SafeNamedParam {
    @GET
    public Response search(@QueryParam("q") String query) {
        // ok: panache-hql-injection
        Person.find("name = :name", Parameters.with("name", query));
        return null;
    }
}

// 6. Non-Quarkus context - no taint source
class SafeNonQuarkus {
    void doStuff() {
        String val = "hello";
        // ok: panache-hql-injection
        Person.find("name = " + val);
    }
}
