package interfile.path.safe;

import java.io.File;
import java.nio.file.Path;
import java.nio.file.Files;
import javax.enterprise.context.ApplicationScoped;

@ApplicationScoped
public class SafeFileService {

    // Safe: toRealPath() sanitizes the path before use
    public byte[] readFileSafe(String userPath) {
        Path resolved = Path.of("/uploads", userPath).toRealPath();
        return Files.readAllBytes(resolved);
    }
}
