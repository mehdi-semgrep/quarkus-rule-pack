import javax.ws.rs.Path;
import javax.ws.rs.POST;
import javax.ws.rs.GET;
import javax.ws.rs.Consumes;
import javax.inject.Inject;

// === Vulnerable cases ===

// 1. @POST returning TemplateInstance without CSRF protection
@Path("/v1")
class VulnPostTemplate {
    // ruleid: csrf-missing-filter
    @POST
    public TemplateInstance submit(String body) {
        return null;
    }
}

// 2. @POST returning Uni<TemplateInstance> without CSRF protection
@Path("/v2")
class VulnPostUniTemplate {
    // ruleid: csrf-missing-filter
    @POST
    public Uni<TemplateInstance> submit(String body) {
        return null;
    }
}

// 3. @POST consuming form-urlencoded without CSRF
@Path("/v3")
class VulnPostFormUrlencoded {
    // ruleid: csrf-missing-filter
    @POST
    @Consumes("application/x-www-form-urlencoded")
    public Object submit(String body) {
        return null;
    }
}

// === Safe cases ===

// 4. @POST with @CSRFTokenForm annotation
@Path("/s1")
class SafeCSRFAnnotation {
    // ok: csrf-missing-filter
    @POST
    @CSRFTokenForm
    public TemplateInstance submit(String body) {
        return null;
    }
}

// 5. @POST in class with CSRFToken field
@Path("/s2")
class SafeCSRFField {
    @Inject
    CSRFToken csrfToken;

    // ok: csrf-missing-filter
    @POST
    public TemplateInstance submit(String body) {
        return null;
    }
}

// 6. @GET method (not @POST)
@Path("/s3")
class SafeGetMethod {
    // ok: csrf-missing-filter
    @GET
    public TemplateInstance show() {
        return null;
    }
}
