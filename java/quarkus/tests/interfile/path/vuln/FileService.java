package interfile.path.vuln;

import java.io.File;
import java.io.FileInputStream;
import java.nio.file.Files;
import java.nio.file.Paths;
import javax.enterprise.context.ApplicationScoped;

@ApplicationScoped
public class FileService {

    // Sink: tainted path flows into new File()
    public byte[] readFile(String path) {
        File f = new File(path);
        return Files.readAllBytes(f.toPath());
    }

    // Sink: tainted filename flows into Paths.get()
    public Object streamFile(String filename) {
        return new FileInputStream(Paths.get("/uploads", filename).toFile());
    }
}
