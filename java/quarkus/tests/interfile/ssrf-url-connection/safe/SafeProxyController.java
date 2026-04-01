package interfile.ssrf.safe;

import jakarta.ws.rs.Path;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.QueryParam;
import jakarta.inject.Inject;

@Path("/safe-proxy")
public class SafeProxyController {

    @Inject
    SafeHttpFetchService fetchService;

    // Safe: hardcoded URL, user input only selects resource ID
    @GET
    public Object proxy(@QueryParam("id") String id) throws Exception {
        int numericId = Integer.parseInt(id);
        return fetchService.fetchById(numericId);
    }
}
