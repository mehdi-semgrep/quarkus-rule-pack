import javax.ws.rs.Path;
import javax.ws.rs.GET;
import javax.ws.rs.POST;
import javax.ws.rs.DELETE;

// === Vulnerable cases ===

// 1. @GET endpoint without any auth annotation
@Path("/v1")
class VulnGetNoAuth {
    // ruleid: unannotated-rest-endpoint
    @GET
    public Object list() {
        return null;
    }
}

// 2. @POST endpoint without auth
@Path("/v2")
class VulnPostNoAuth {
    // ruleid: unannotated-rest-endpoint
    @POST
    public Object create(Object body) {
        return null;
    }
}

// 3. @DELETE endpoint without auth
@Path("/v3")
class VulnDeleteNoAuth {
    // ruleid: unannotated-rest-endpoint
    @DELETE
    public void remove() {
    }
}

// === Safe cases ===

// 4. @GET with @RolesAllowed on method
@Path("/s1")
class SafeRolesAllowed {
    // ok: unannotated-rest-endpoint
    @GET
    @RolesAllowed("admin")
    public Object list() {
        return null;
    }
}

// 5. @POST inside class with @Authenticated
@Path("/s2")
@Authenticated
class SafeClassAuth {
    // ok: unannotated-rest-endpoint
    @POST
    public Object create(Object body) {
        return null;
    }
}

// 6. Non-HTTP method in @Path class (no verb annotation)
@Path("/s3")
class SafeNoVerb {
    // ok: unannotated-rest-endpoint
    public Object helper() {
        return null;
    }
}
