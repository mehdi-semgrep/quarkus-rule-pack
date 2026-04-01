import javax.ws.rs.Path;
import javax.ws.rs.GET;
import javax.ws.rs.QueryParam;
import javax.ws.rs.PathParam;
import javax.ws.rs.FormParam;
import javax.ws.rs.core.Response;
import org.jboss.resteasy.reactive.RestQuery;
import org.jboss.resteasy.reactive.RestPath;
import io.vertx.ext.web.RoutingContext;
import java.net.URI;
import java.net.URL;

// === Vulnerable cases ===

// 1. @QueryParam -> URI.create()
@Path("/v1")
class VulnQueryParamUri {
    @GET
    public Response proxy(@QueryParam("url") String url) {
        // ruleid: ssrf-rest-client
        URI target = URI.create(url);
        return null;
    }
}

// 2. @RestQuery -> RestClientBuilder.baseUri()
@Path("/v2")
class VulnRestQueryBuilder {
    @GET
    public Response call(@RestQuery String endpoint) {
        // ruleid: ssrf-rest-client
        RestClientBuilder.newBuilder().baseUri(URI.create(endpoint));
        return null;
    }
}

// 3. RoutingContext -> new URL()
class VulnRoutingCtxUrl {
    void handle(RoutingContext ctx) {
        String input = ctx.request().getParam("target");
        // ruleid: ssrf-rest-client
        URL u = new URL(input);
    }
}

// === Safe cases ===

// 4. URI.create with literal string
@Path("/s1")
class SafeLiteralUri {
    @GET
    public Response call(@QueryParam("id") String id) {
        // ok: ssrf-rest-client
        URI target = URI.create("https://api.internal.com/v1");
        return null;
    }
}

// 5. new URL with literal string
@Path("/s2")
class SafeLiteralUrl {
    @GET
    public Response call(@QueryParam("id") String id) {
        // ok: ssrf-rest-client
        URL u = new URL("https://api.internal.com/v1");
        return null;
    }
}

// 6. Non-Quarkus context
class SafeNonQuarkus {
    void doStuff() {
        String endpoint = "https://safe.example.com";
        // ok: ssrf-rest-client
        URI.create(endpoint);
    }
}
