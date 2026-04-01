package interfile.panache.safe;

import javax.ws.rs.Path;
import javax.ws.rs.GET;
import javax.ws.rs.QueryParam;
import javax.inject.Inject;

@Path("/safe-search")
public class SafeSearchController {

    @Inject
    SafeSearchService searchService;

    // Safe: service uses parameterized query
    @GET
    public Object search(@QueryParam("q") String query) {
        return searchService.findByName(query);
    }

    // Safe: controller sanitizes before passing to service
    @GET
    @Path("/parsed")
    public Object searchById(@QueryParam("id") String id) {
        long safeId = Long.parseLong(id);
        return searchService.findById(safeId);
    }
}
