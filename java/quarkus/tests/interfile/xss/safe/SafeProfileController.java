package interfile.xss.safe;

import javax.ws.rs.Path;
import javax.ws.rs.GET;
import javax.ws.rs.QueryParam;
import javax.inject.Inject;

@Path("/safe-profile")
public class SafeProfileController {

    @Inject
    SafeTemplateRenderer renderer;

    // Safe: renderer escapes HTML before template injection
    @GET
    public Object viewProfile(@QueryParam("name") String name) {
        return renderer.renderProfile(name);
    }
}
