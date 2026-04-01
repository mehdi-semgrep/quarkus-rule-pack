import javax.ws.rs.Path;
import javax.ws.rs.GET;
import javax.ws.rs.POST;
import javax.ws.rs.QueryParam;
import javax.ws.rs.PathParam;
import javax.ws.rs.FormParam;
import javax.ws.rs.CookieParam;
import javax.ws.rs.core.Response;
import org.jboss.resteasy.reactive.RestQuery;
import org.jboss.resteasy.reactive.RestPath;
import org.jboss.resteasy.reactive.RestForm;
import org.jboss.resteasy.reactive.RestCookie;
import io.vertx.ext.web.RoutingContext;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URI;

// === Vulnerable cases ===

// 1. @QueryParam -> new URL() -> openConnection() -> getContent()
@Path("/v1")
class VulnQueryParamOpenConn {
    @GET
    public Object fetch(@QueryParam("url") String url) throws Exception {
        URL target = new URL(url);
        // ruleid: ssrf-url-connection
        return target.openConnection().getContent();
    }
}

// 2. @RestQuery (no args) -> new URL() -> openStream()
@Path("/v2")
class VulnRestQueryOpenStream {
    @GET
    public InputStream proxy(@RestQuery String endpoint) throws Exception {
        URL target = new URL(endpoint);
        // ruleid: ssrf-url-connection
        return target.openStream();
    }
}

// 3. @PathParam -> new URL() -> getContent()
@Path("/v3/{target}")
class VulnPathParamGetContent {
    @GET
    public Object get(@PathParam("target") String target) throws Exception {
        URL url = new URL(target);
        // ruleid: ssrf-url-connection
        return url.getContent();
    }
}

// 4. @FormParam -> new URL() -> openConnection()
@Path("/v4")
class VulnFormParamOpenConn {
    @POST
    public Object submit(@FormParam("link") String link) throws Exception {
        URL url = new URL(link);
        // ruleid: ssrf-url-connection
        HttpURLConnection conn = (HttpURLConnection) url.openConnection();
        return conn.getResponseCode();
    }
}

// 5. RoutingContext -> new URL() -> openStream()
class VulnRoutingCtxStream {
    void handle(RoutingContext ctx) throws Exception {
        String input = ctx.request().getParam("url");
        URL url = new URL(input);
        // ruleid: ssrf-url-connection
        InputStream is = url.openStream();
    }
}

// 6. String concat in URL -> openConnection()
@Path("/v6")
class VulnConcatUrl {
    @GET
    public Object fetch(@QueryParam("host") String host) throws Exception {
        URL url = new URL("http://" + host + "/api");
        // ruleid: ssrf-url-connection
        return url.openConnection().getContent();
    }
}

// 7. StringBuilder propagation -> openStream()
@Path("/v7")
class VulnStringBuilderUrl {
    @GET
    public InputStream fetch(@RestQuery String domain) throws Exception {
        StringBuilder sb = new StringBuilder("https://");
        sb.append(domain);
        sb.append("/data");
        URL url = new URL(sb.toString());
        // ruleid: ssrf-url-connection
        return url.openStream();
    }
}

// 8. @RestQuery with explicit name arg -> openConnection()
@Path("/v8")
class VulnRestQueryExplicitName {
    @GET
    public Object fetch(@RestQuery("target") String target) throws Exception {
        URL url = new URL(target);
        // ruleid: ssrf-url-connection
        return url.openConnection().getContent();
    }
}

// 9. Jakarta EE namespace (@jakarta.ws.rs.QueryParam)
@Path("/v9")
class VulnJakartaQueryParam {
    @GET
    public Object fetch(@jakarta.ws.rs.QueryParam("url") String url) throws Exception {
        URL target = new URL(url);
        // ruleid: ssrf-url-connection
        return target.openStream();
    }
}

// 10. @CookieParam -> SSRF
@Path("/v10")
class VulnCookieParamSsrf {
    @GET
    public Object fetch(@CookieParam("webhook") String webhook) throws Exception {
        URL url = new URL(webhook);
        // ruleid: ssrf-url-connection
        return url.openConnection().getContent();
    }
}

// 11. @RestCookie -> SSRF
@Path("/v11")
class VulnRestCookieSsrf {
    @GET
    public Object fetch(@RestCookie String callbackUrl) throws Exception {
        URL url = new URL(callbackUrl);
        // ruleid: ssrf-url-connection
        return url.openStream();
    }
}

// === Safe cases ===

// 12. Hardcoded URL -> openConnection()
@Path("/s1")
class SafeHardcodedUrl {
    @GET
    public Object fetch(@QueryParam("unused") String unused) throws Exception {
        URL url = new URL("https://api.internal.com/v1/data");
        // ok: ssrf-url-connection
        return url.openConnection().getContent();
    }
}

// 13. No user input - internal method
class SafeInternalUrl {
    void fetchConfig() throws Exception {
        URL url = new URL("https://config.internal.com/settings");
        // ok: ssrf-url-connection
        InputStream is = url.openStream();
    }
}

// 14. Integer.parseInt sanitizer
@Path("/s3")
class SafeIntParsed {
    @GET
    public Object fetch(@QueryParam("port") String port) throws Exception {
        int p = Integer.parseInt(port);
        URL url = new URL("https://api.internal.com:" + p + "/data");
        // ok: ssrf-url-connection
        return url.openConnection().getContent();
    }
}

// 15. Hardcoded URL with openStream
@Path("/s4")
class SafeHardcodedStream {
    @GET
    public InputStream list() throws Exception {
        URL url = new URL("https://feeds.example.com/rss");
        // ok: ssrf-url-connection
        return url.openStream();
    }
}
