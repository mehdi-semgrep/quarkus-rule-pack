import javax.ws.rs.Path;
import javax.ws.rs.core.Context;
import javax.ws.rs.core.SecurityContext;
import javax.ws.rs.core.UriInfo;
import javax.inject.Inject;

// === Vulnerable cases ===

// 1. @CacheResult in class with @Context SecurityContext
@Path("/v1")
class VulnCacheContext {
    @Context
    SecurityContext securityContext;

    // ruleid: cache-result-context-leak
    @CacheResult(cacheName = "users")
    public Object getUser(String id) {
        return null;
    }
}

// 2. @CacheResult in class with @Inject SecurityContext
@Path("/v2")
class VulnCacheInject {
    @Inject
    SecurityContext securityContext;

    // ruleid: cache-result-context-leak
    @CacheResult(cacheName = "data")
    public Object getData(String key) {
        return null;
    }
}

// 3. @CacheResult in class with @Context UriInfo
@Path("/v3")
class VulnCacheUriInfo {
    @Context
    UriInfo uriInfo;

    // ruleid: cache-result-context-leak
    @CacheResult(cacheName = "info")
    public Object getInfo(String key) {
        return null;
    }
}

// === Safe cases ===

// 4. @CacheResult without any request-context fields
class SafeCacheNoContext {
    // ok: cache-result-context-leak
    @CacheResult(cacheName = "config")
    public Object getConfig(String key) {
        return null;
    }
}

// 5. Request-scoped context but no @CacheResult
@Path("/s1")
class SafeContextNoCache {
    @Context
    SecurityContext securityContext;

    // ok: cache-result-context-leak
    public Object getUser(String id) {
        return null;
    }
}

// 6. Non-related class
class SafeNonRelated {
    // ok: cache-result-context-leak
    public Object helper() {
        return null;
    }
}
