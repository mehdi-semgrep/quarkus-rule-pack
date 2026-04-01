package interfile.path.safe;

import javax.ws.rs.Path;
import javax.ws.rs.GET;
import javax.ws.rs.QueryParam;
import javax.inject.Inject;

@Path("/safe-download")
public class SafeDownloadController {

    @Inject
    SafeFileService fileService;

    // Safe: service canonicalizes path before use
    @GET
    public byte[] download(@QueryParam("path") String path) {
        return fileService.readFileSafe(path);
    }
}
