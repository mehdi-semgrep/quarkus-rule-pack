import javax.ws.rs.Path;
import javax.ws.rs.GET;
import javax.ws.rs.QueryParam;
import javax.ws.rs.core.Response;
import org.jboss.resteasy.reactive.RestQuery;
import io.vertx.ext.web.RoutingContext;

// === Vulnerable cases ===

// 1. @QueryParam -> Template.data(key, value)
@Path("/v1")
class VulnQueryParamTemplate {
    @GET
    public Object render(@QueryParam("name") String name) {
        // ruleid: qute-xss-injection
        return template.data("name", name);
    }
}

// 2. @RestQuery -> Templates.render(value)
@Path("/v2")
class VulnRestQueryTemplates {
    @GET
    public Object render(@RestQuery String input) {
        // ruleid: qute-xss-injection
        return Templates.page(input);
    }
}

// 3. RoutingContext -> Engine.parse(value)
class VulnRoutingCtxEngine {
    void handle(RoutingContext ctx) {
        String body = ctx.getBodyAsString();
        // ruleid: qute-xss-injection
        engine.parse(body);
    }
}

// === Safe cases ===

// 4. Encode.forHtml() sanitizer
@Path("/s1")
class SafeEncodeForHtml {
    @GET
    public Object render(@QueryParam("name") String name) {
        String safe = Encode.forHtml(name);
        // ok: qute-xss-injection
        return template.data("name", safe);
    }
}

// 5. StringEscapeUtils.escapeHtml4() sanitizer
@Path("/s2")
class SafeEscapeHtml {
    @GET
    public Object render(@QueryParam("name") String name) {
        String safe = StringEscapeUtils.escapeHtml4(name);
        // ok: qute-xss-injection
        return template.data("name", safe);
    }
}

// 6. Non-Quarkus context
class SafeNonQuarkus {
    void doStuff() {
        String val = "hello";
        // ok: qute-xss-injection
        template.data("name", val);
    }
}
