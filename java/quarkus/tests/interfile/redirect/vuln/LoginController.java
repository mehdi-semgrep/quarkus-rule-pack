package interfile.redirect.vuln;

import jakarta.ws.rs.Path;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.QueryParam;
import jakarta.inject.Inject;

@Path("/login")
public class LoginController {

    @Inject
    RedirectService redirectService;

    // Jakarta @QueryParam -> cross-file open redirect
    @GET
    public Object afterLogin(@QueryParam("returnTo") String returnTo) throws Exception {
        return redirectService.redirectTo(returnTo);
    }
}
