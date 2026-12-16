use magic_cap::mutable::MutableWriteCap;
use magic_cap::{ImmutableReadCap, connect_catalog, connect_publisher};
use magic_cap_cli::{
    BothCaps, main_anthology_create, main_anthology_list, main_debug_identifier, main_debug_info,
    main_decrypt, main_encrypt, main_export, main_mutable_create, main_mutable_show,
    main_mutable_update, main_reduce, main_verify,
};
use tracing_subscriber::FmtSubscriber;

// b'\xbd\xe1\xb4\x19\xc1+\xa9\xe8\xd9h\xc6u\xe5\xea\x01'
// ^ encrypted "attack at dawn!" with key all zeros, IV all zeros
// using tahoe libs.
use std::path::PathBuf;
//use std::sync::Arc;
use url::Url;

use clap::{Args, Parser, Subcommand};
use magic_cap::{ImmutableCatalog, ImmutablePublisher};
use tracing::{Level, debug, error};

#[derive(Parser)]
#[command(version)]
#[command(about = "
        ┏┳┓┏━┓┏━╸╻┏━╸        ┏━╸┏━┓┏━┓
O------ ┃┃┃┣━┫┃╺┓┃┃    ---   ┃  ┣━┫┣━┛ ------O
        ╹ ╹╹ ╹┗━┛╹┗━╸        ┗━╸╹ ╹╹

Create, read and verify Magic Cap strings and encrypted data.

Data is a file containing encrypted data and associated metadata.

A Read Cap is a string containing secret information to decrypt a corresponding Data.

A Verify Cap has only the power to confirm that the data is correct.
Any Read Cap may be turned into a Verify Cap offline.

Anyone with both the Data and corresponding Read Cap may re-create the plaintext.
")]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
    /// ERROR, WARN, INFO, DEBUG, TRACE in that order.
    #[arg(short, long, default_value_t = Level::INFO)]
    loglevel: Level,

    // todo: does clap have a way to error when passing --catalog to
    // a subcommand that doesn't need / want it?
    #[arg(
        short = 'c',
        long = "catalog",
        help = "A way to find and read Data. A local catalog root directory or a URL to the ReST API"
    )]
    catalogs: Vec<String>,
}

#[derive(Subcommand)]
#[command(arg_required_else_help(true))]
enum DebugCommands {
    #[command(
        about = "Convert given Read Cap (or Verify Cap) to a Location-Id",
        name = "id"
    )]
    Identifier { readcap: ImmutableReadCap },

    #[command(about = "Print human-readable information about the Read Cap")]
    Info { readcap: ImmutableReadCap },
}

#[derive(Subcommand)]
#[command(arg_required_else_help(true))]
enum AnthologyCommands {
    #[command(about = "Create a new Anthology into a (possibly existing) Catalog")]
    Create { directory: PathBuf },

    #[command(about = "List the contents of an Anthology")]
    List { readcap: ImmutableReadCap },
    // talked about having a "anthology download" or similar that will
    // take an anthology and download it locally -- but probably wants
    // more thinking? Like maybe this is a good idea for anything or
    // any collection of Read Caps you have?
    //#[command(about = "")]
    //Download {
    //    directory: PathBuf,
    //},
}

#[derive(Subcommand)]
#[command(arg_required_else_help(true))]
enum MutableCommands {
    #[command(about = "Create a brand new Mutable and output the private and public caps")]
    Create {
        /// output only the private cap
        #[arg(short, long)]
        private_only: bool,

        /// initial value of the mutable
        readcap: ImmutableReadCap,
    },

    #[command(about = "Change the contents of an existing Mutable")]
    Update {
        mutable: MutableWriteCap,
        readcap: ImmutableReadCap,
    },

    #[command(about = "Printe the contents (Read Cap) of an existing Mutable")]
    Show { mutable: MutableWriteCap },
}

#[derive(Subcommand)]
#[command(arg_required_else_help(true))]
enum Commands {
    #[command(about = "turn plaintext into a Read Cap + ciphertext")]
    Encrypt {
        // non-optional source of data
        plaintext: PathBuf,

        #[arg(
            short = 'p',
            long = "publisher",
            required = true,
            name = "PUBLISHER",
            help = "Where to publish the Data (e.g. local catalog root directory)"
        )]
        publisher: String,

        #[arg(short, long, default_value_t = 4096)]
        blocksize: usize, // not Option because we have a default value
    },

    #[command(about = "turn a Read Cap + ciphertext into plaintext")]
    Decrypt {
        // this flatten is VERY IMPORTANT and took me days to discover.
        //        #[command(flatten)]
        //        ciphertext_loader: CiphertextLoad,

        // non-optional magic-cap string
        cap: BothCaps,

        #[arg(
            short,
            long,
            value_name("FNAME"),
            help("path to write plaintext to (default: stdout)")
        )]
        plaintext: Option<PathBuf>,
        // #[arg(short, long)]
        // crypt_text: PathBuf,
    },

    #[command(about = "Confirm a ciphertext is valid")]
    Verify {
        cap: String,
        //        #[arg(short, long)]
        //        ciphertext: PathBuf,
    },

    #[command(about = "Turn a Read Cap into a less-powerful Verify Cap")]
    Reduce { cap: String },

    #[command(
        about = "Turn a disc Catalog into one suitable for static hosting (as the REST API)."
    )]
    Export {
        #[arg(help("local path of a Catalog"))]
        catalog: PathBuf,
        #[arg(help("output path for the REST-style static-hostable files"))]
        output: PathBuf,
    },

    #[command(
        about = "Debugging tools. Be careful copy-pasting any of these from untrusted sources"
    )]
    Debug {
        #[command(subcommand)]
        command: Option<DebugCommands>,
    },

    #[command(about = "Tools to create and manipulate Anthologies")]
    Anthology {
        #[command(subcommand)]
        command: Option<AnthologyCommands>,
    },

    #[command(
        about = "Publish mutables on the Mainline DHT",
        long_about = "Mutables may be updated by one computer and read (or verified)  on many other computers"
    )]
    Mutable {
        #[command(subcommand)]
        command: Option<MutableCommands>,
    },
}

/// When decrypting ciphertext, where is that ciphertext?
/// Catalog or File?
#[derive(Args, Clone)]
#[group(required = true, multiple = true)]
struct CiphertextLoad {
    #[arg(
        long,
        value_name("PATH"),
        env("MCAP_CATALOG"),
        help("root directory of a ciphertext catalog")
    )]
    local_catalog: Vec<PathBuf>,

    #[arg(
        long,
        value_name("URL"),
        env("MCAP_URL"),
        help("root URL of a ciphertext catalog")
    )]
    url_catalog: Vec<Url>,

    #[arg(
        short,
        long,
        value_name("FNAME"),
        help("path to a .mcap ciphertext file")
    )]
    local_file: Vec<PathBuf>,

    #[arg(short, long, value_name("URL"), help("url of the ciphertext file"))]
    url_file: Vec<Url>,
}

/// When encrypting, where does the output go?
/// Catalog, File, or both?
#[derive(Args, Clone, Debug)]
#[group(multiple = true)]
struct CiphertextStore {
    // index in a catalog
    #[arg(long)]
    catalog: Option<PathBuf>,
    // write to a local file
    #[arg(short, long)]
    output_file: Option<PathBuf>,
}

fn parse_catalogs(configs: &Vec<String>) -> Vec<Box<dyn ImmutableCatalog<'_>>> {
    let mut catalogs: Vec<Box<dyn ImmutableCatalog>> = vec![];
    for cfg in configs {
        match connect_catalog(cfg) {
            Ok(catalog) => catalogs.push(catalog),
            Err(e) => {
                println!("--catalog: {}", e);
                std::process::exit(3);
            }
        }
    }
    catalogs
}

fn parse_publisher(cfg: &str) -> Box<dyn ImmutablePublisher<'_>> {
    match connect_publisher(cfg) {
        Ok(publisher) => publisher,
        Err(e) => {
            println!("--publisher: {}", e);
            std::process::exit(3);
        }
    }
}

fn main() {
    let cli = Cli::parse();
    // This will show TRACE, DEBUG, INFO, WARN and ERROR; see tokio's tracing examples
    let subscriber = FmtSubscriber::builder()
        .with_max_level(cli.loglevel)
        .with_writer(std::io::stderr)
        .finish();
    let _fail = tracing::subscriber::set_global_default(subscriber);
    debug!("after tracing subscriber init");
    debug!("set log level to {}", cli.loglevel);

    // convert any Catalog configurations into proper objects
    let mut catalogs: Vec<Box<dyn ImmutableCatalog>> = parse_catalogs(&cli.catalogs);

    let result = match &cli.command {
        // if the MCAP output went to stdout a user will have a pretty
        // hard time separating the data file from the mcap string, so
        // we write the mcap string to stderr
        Some(Commands::Encrypt {
            plaintext,
            publisher,
            blocksize,
        }) => main_encrypt(
            &mut std::io::stdout(),
            plaintext,
            parse_publisher(publisher),
            *blocksize,
        ),
        Some(Commands::Decrypt {
            cap,
            //            ciphertext_loader: ciphertext_load,
            plaintext,
        }) => main_decrypt(&cap, &catalogs, plaintext),
        Some(Commands::Verify { cap }) => main_verify(cap, &mut catalogs),
        Some(Commands::Reduce { cap }) => main_reduce(&mut std::io::stdout(), cap),
        Some(Commands::Export { catalog, output }) => {
            main_export(&mut std::io::stdout(), catalog, output)
        }
        // todo: might make sense to promote --catalog to top-level
        Some(Commands::Debug { command }) => match command {
            Some(DebugCommands::Identifier { readcap }) => main_debug_identifier(readcap),
            Some(DebugCommands::Info { readcap }) => main_debug_info(readcap, &catalogs),
            None => Ok(()),
        },
        Some(Commands::Anthology { command }) => match command {
            Some(AnthologyCommands::Create { directory }) => main_anthology_create(directory),
            Some(AnthologyCommands::List { readcap }) => main_anthology_list(&catalogs, readcap),
            None => Ok(()),
        },
        Some(Commands::Mutable { command }) => match command {
            Some(MutableCommands::Create {
                readcap,
                private_only,
            }) => main_mutable_create(readcap, *private_only),
            Some(MutableCommands::Update { mutable, readcap }) => {
                main_mutable_update(mutable, readcap)
            }
            Some(MutableCommands::Show { mutable }) => main_mutable_show(mutable),
            None => Ok(()),
        },
        None => Ok(()),
    };
    if let Err(e) = result {
        error!("Error: {}", e);
        std::process::exit(2);
    }
}
