import javax.ws.rs.Path;
import javax.ws.rs.GET;
import javax.ws.rs.POST;
import javax.ws.rs.QueryParam;
import javax.ws.rs.PathParam;
import javax.ws.rs.FormParam;
import javax.ws.rs.HeaderParam;
import javax.ws.rs.CookieParam;
import javax.ws.rs.core.Response;
import org.jboss.resteasy.reactive.RestQuery;
import org.jboss.resteasy.reactive.RestPath;
import org.jboss.resteasy.reactive.RestForm;
import org.jboss.resteasy.reactive.RestResponse;
import org.jboss.resteasy.reactive.RestCookie;
import io.vertx.ext.web.RoutingContext;
import jakarta.servlet.http.HttpServletResponse;
import java.net.URI;

// === Vulnerable cases ===

// 1. @QueryParam -> URI -> Response.seeOther() (JAX-RS standard)
@Path("/v1")
class VulnQueryParamSeeOther {
    @GET
    public Response redirect(@QueryParam("url") String url) throws Exception {
        URI target = new URI(url);
        // ruleid: open-redirect
        return Response.seeOther(target).build();
    }
}

// 2. @RestQuery (no args) -> URI -> RestResponse.seeOther() (Quarkus)
@Path("/v2")
class VulnRestQuerySeeOther {
    @GET
    public RestResponse<Void> redirect(@RestQuery String redirectUrl) throws Exception {
        URI target = new URI(redirectUrl);
        // ruleid: open-redirect
        return RestResponse.seeOther(target);
    }
}

// 3. @PathParam -> Response.temporaryRedirect() (307)
@Path("/v3/{dest}")
class VulnPathParamTempRedirect {
    @GET
    public Response redirect(@PathParam("dest") String dest) throws Exception {
        URI target = new URI(dest);
        // ruleid: open-redirect
        return Response.temporaryRedirect(target).build();
    }
}

// 4. @FormParam -> HttpServletResponse.sendRedirect()
@Path("/v4")
class VulnFormParamServlet {
    @POST
    public void submit(@FormParam("next") String next, HttpServletResponse resp) throws Exception {
        // ruleid: open-redirect
        resp.sendRedirect(next);
    }
}

// 5. RoutingContext -> ctx.redirect()
class VulnRoutingCtxRedirect {
    void handle(RoutingContext ctx) throws Exception {
        String target = ctx.request().getParam("target");
        // ruleid: open-redirect
        ctx.redirect(target);
    }
}

// 6. @QueryParam -> string concat -> sendRedirect
@Path("/v6")
class VulnConcatRedirect {
    @GET
    public void redirect(@QueryParam("path") String path, HttpServletResponse resp) throws Exception {
        String url = "https://example.com/" + path;
        // ruleid: open-redirect
        resp.sendRedirect(url);
    }
}

// 7. @RestQuery (no args) -> RestResponse.temporaryRedirect()
@Path("/v7")
class VulnRestQueryTempRedirect {
    @GET
    public RestResponse<Void> redirect(@RestQuery String location) throws Exception {
        URI target = new URI(location);
        // ruleid: open-redirect
        return RestResponse.temporaryRedirect(target);
    }
}

// 8. @HeaderParam -> Response.seeOther() (Referer-based redirect)
@Path("/v8")
class VulnHeaderParamRedirect {
    @GET
    public Response back(@HeaderParam("Referer") String referer) throws Exception {
        URI target = new URI(referer);
        // ruleid: open-redirect
        return Response.seeOther(target).build();
    }
}

// 9. @RestQuery with explicit name arg -> RestResponse.seeOther()
@Path("/v9")
class VulnRestQueryExplicitName {
    @GET
    public RestResponse<Void> redirect(@RestQuery("next") String next) throws Exception {
        URI target = new URI(next);
        // ruleid: open-redirect
        return RestResponse.seeOther(target);
    }
}

// 10. Jakarta EE namespace (@jakarta.ws.rs.QueryParam)
@Path("/v10")
class VulnJakartaQueryParam {
    @GET
    public Response redirect(@jakarta.ws.rs.QueryParam("url") String url) throws Exception {
        URI target = new URI(url);
        // ruleid: open-redirect
        return Response.seeOther(target).build();
    }
}

// 11. @CookieParam -> redirect
@Path("/v11")
class VulnCookieParamRedirect {
    @GET
    public Response redirect(@CookieParam("returnTo") String returnTo) throws Exception {
        URI target = new URI(returnTo);
        // ruleid: open-redirect
        return Response.seeOther(target).build();
    }
}

// 12. @RestCookie -> redirect
@Path("/v12")
class VulnRestCookieRedirect {
    @GET
    public RestResponse<Void> redirect(@RestCookie String returnUrl) throws Exception {
        URI target = new URI(returnUrl);
        // ruleid: open-redirect
        return RestResponse.seeOther(target);
    }
}

// 13. Response.status(302).header("Location", ...) pattern
@Path("/v13")
class VulnStatusHeaderRedirect {
    @GET
    public Response redirect(@QueryParam("url") String url) {
        // ruleid: open-redirect
        return Response.status(302).header("Location", url).build();
    }
}

// 14. Response.status(301).header("Location", ...) permanent redirect
@Path("/v14")
class VulnPermanentRedirect {
    @GET
    public Response redirect(@QueryParam("url") String url) {
        // ruleid: open-redirect
        return Response.status(301).header("Location", url).build();
    }
}

// === Safe cases ===

// 15. Hardcoded redirect URL
@Path("/s1")
class SafeHardcoded {
    @GET
    public Response redirect(@QueryParam("unused") String unused) throws Exception {
        // ok: open-redirect
        return Response.seeOther(new URI("/dashboard")).build();
    }
}

// 16. Hardcoded URI.create() redirect
@Path("/s2")
class SafeHardcodedUriCreate {
    @GET
    public RestResponse<Void> redirect() {
        // ok: open-redirect
        return RestResponse.seeOther(URI.create("/home"));
    }
}

// 17. No user input - internal redirect
class SafeInternal {
    public Response doRedirect() throws Exception {
        URI target = new URI("https://app.internal.com/login");
        // ok: open-redirect
        return Response.temporaryRedirect(target).build();
    }
}

// 18. Hardcoded sendRedirect
@Path("/s4")
class SafeHardcodedServlet {
    @GET
    public void redirect(HttpServletResponse resp) throws Exception {
        // ok: open-redirect
        resp.sendRedirect("/login");
    }
}

// 19. Integer.parseInt sanitizer
@Path("/s5")
class SafeIntParsed {
    @GET
    public Response redirect(@QueryParam("id") String id) throws Exception {
        int numId = Integer.parseInt(id);
        URI target = new URI("/items/" + numId);
        // ok: open-redirect
        return Response.seeOther(target).build();
    }
}

// 20. Hardcoded status(302).header("Location", ...)
@Path("/s6")
class SafeHardcodedStatusHeader {
    @GET
    public Response redirect() {
        // ok: open-redirect
        return Response.status(302).header("Location", "/dashboard").build();
    }
}
