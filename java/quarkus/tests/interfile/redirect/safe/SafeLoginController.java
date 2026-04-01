package interfile.redirect.safe;

import jakarta.ws.rs.Path;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.QueryParam;
import jakarta.inject.Inject;

@Path("/safe-login")
public class SafeLoginController {

    @Inject
    SafeRedirectService redirectService;

    // Safe: redirect service uses hardcoded dashboard URL
    @GET
    public Object afterLogin(@QueryParam("unused") String unused) throws Exception {
        return redirectService.redirectToDashboard();
    }
}
