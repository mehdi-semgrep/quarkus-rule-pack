package interfile.xss.vuln;

import javax.ws.rs.Path;
import javax.ws.rs.GET;
import javax.ws.rs.QueryParam;
import javax.inject.Inject;

@Path("/profile")
public class ProfileController {

    @Inject
    TemplateRenderer renderer;

    // @QueryParam -> renderer.renderProfile() -> template.data() in another file
    @GET
    public Object viewProfile(@QueryParam("name") String name) {
        return renderer.renderProfile(name);
    }
}
