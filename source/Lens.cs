using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Collections.Generic;
using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using System.Diagnostics;
using System.Drawing;
using System.Windows.Forms;
using System.Web.Script.Serialization;
using System.Security.Cryptography;

class Item {
 public string name; public Item parent; public List<Item> kids;
 public long size,disk,time,id; public int files; public string issue;
 public bool dir {get{return kids!=null;}}
 public string path {get{return parent==null?name:Path.Combine(parent.path,name);}}
 public Item(string n,Item p,bool folder){name=n;parent=p;if(folder)kids=new List<Item>();else files=1;}
 public object Data(){return new {path,kind=parent==null&&dir&&!Path.IsPathRooted(name)?"type":dir?"folder":"file",allocatedBytes=disk,logicalBytes=size,files,issue};}
}
class Scan {
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
 static extern IntPtr CreateFile(string path,uint access,uint share,IntPtr sa,uint disposition,uint flags,IntPtr template);
 [DllImport("kernel32.dll",SetLastError=true)]
 static extern bool GetFileInformationByHandleEx(IntPtr h,int type,IntPtr buf,int len);
 [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
 public Item root; public int count,folders; public long ms; public volatile bool stop=false;
 public List<Item> all=new List<Item>(),errors=new List<Item>(),types=new List<Item>();
 BlockingCollection<Item> queue=new BlockingCollection<Item>(); int pending=1;
 public static string Local(string s){
  string p=Path.GetFullPath(s).TrimEnd('\\'); if(p.Length<2||p[1]!=':'||new DriveInfo(p.Substring(0,1)).DriveType!=DriveType.Fixed)throw new Exception("Choose a local fixed drive.");
  if(p.Length==2)p+="\\";
  for(string q=p;q!=null;q=Path.GetDirectoryName(q)){
   if(q.Length>3&&(q.EndsWith(".")||q.EndsWith(" ")||q.IndexOf(':',2)>=0))throw new Exception("Unsupported path.");
   if((File.GetAttributes(q)&FileAttributes.ReparsePoint)!=0)throw new Exception("Choose a path without links or cloud placeholders.");
  }return p;
 }
 public Scan(string s){string p=Local(s);if(!Directory.Exists(p))throw new Exception("Folder not found.");root=new Item(p,null,true);}
 void Read(Item d,IntPtr buf){
  IntPtr h=CreateFile(@"\\?\"+d.path,1,7,IntPtr.Zero,3,0x02200000,IntPtr.Zero);
  if(h.ToInt64()==-1){d.issue="Open error "+Marshal.GetLastWin32Error();return;}
  try{
   if(!GetFileInformationByHandleEx(h,9,buf,8)){d.issue="Attributes unavailable";return;}
   if((Marshal.ReadInt32(buf)&1024)!=0){d.issue="Link skipped";return;}
   while(!stop){
    if(!GetFileInformationByHandleEx(h,10,buf,65536)){
     int e=Marshal.GetLastWin32Error();if(e!=18&&e!=2)d.issue="Read error "+e;break;
    }
    IntPtr b=buf;int step;
    do{
     step=Marshal.ReadInt32(b);int attr=Marshal.ReadInt32(b,56);
     string n=Marshal.PtrToStringUni(IntPtr.Add(b,104),Marshal.ReadInt32(b,60)/2);
     if(n!="."&&n!=".."){
      Item f=new Item(n,d,(attr&16)!=0);d.kids.Add(f);
      f.time=Marshal.ReadInt64(b,24);f.id=Marshal.ReadInt64(b,96);
      if((attr&1024)!=0)f.issue="Link or placeholder skipped";
      else if(f.dir){Interlocked.Increment(ref pending);queue.Add(f);}
      else{f.size=Marshal.ReadInt64(b,40);f.disk=Marshal.ReadInt64(b,48);}
     }
     b=IntPtr.Add(b,step);
    }while(step!=0);
   }
  }finally{CloseHandle(h);}
 }
 void Worker(){
  IntPtr buf=Marshal.AllocHGlobal(65536);
  try{foreach(Item d in queue.GetConsumingEnumerable()){
   try{if(!stop)Read(d,buf);}catch(Exception e){d.issue=e.Message;}
   Interlocked.Add(ref count,d.kids.Count);Interlocked.Increment(ref folders);
   if(Interlocked.Decrement(ref pending)==0)queue.CompleteAdding();
  }}finally{Marshal.FreeHGlobal(buf);}
 }
 HashSet<long> ids=new HashSet<long>();Dictionary<string,Item> groups=new Dictionary<string,Item>(StringComparer.OrdinalIgnoreCase);
 public int links;
 void Sum(Item d){
  if(d.issue!=null)errors.Add(d);
  foreach(Item f in d.kids){
   all.Add(f);
   if(f.dir)Sum(f);
   else if(f.issue!=null){errors.Add(f);f.files=0;}
   else{
    if(f.id!=0&&!ids.Add(f.id)){f.disk=0;f.issue="Hard link counted elsewhere";links++;}
    int i=f.name.LastIndexOf('.');string ext=i<=0?"(no extension)":f.name.Substring(i).ToLowerInvariant();
    Item g;if(!groups.TryGetValue(ext,out g))groups[ext]=g=new Item(ext,null,true);
    g.disk+=f.disk;g.size+=f.size;g.files++;
   }
   d.disk+=f.disk;d.size+=f.size;d.files+=f.files;
  }
 }
 public void Aggregate(){Sum(root);types=groups.Values.ToList();groups=null;ids=null;} public Scan Run(){
  Stopwatch t=Stopwatch.StartNew();queue.Add(root);
  Task.WaitAll(Enumerable.Range(0,Math.Min(6,Environment.ProcessorCount)).Select(i=>Task.Factory.StartNew(Worker,TaskCreationOptions.LongRunning)).ToArray());
  queue.Dispose();if(stop)throw new OperationCanceledException();
  Aggregate();ms=t.ElapsedMilliseconds;return this;
 }
 public IEnumerable<Item> Rows(string mode,Item at,string query){
  IEnumerable<Item> rows=mode=="types"?types:mode=="skipped"?errors:mode=="files"?all.Where(x=>!x.dir&&x.files>0):mode=="folders"?all.Where(x=>x.dir):query.Length>0?all:at.kids;
  return query.Length==0?rows:rows.Where(x=>x.name.IndexOf(query,StringComparison.OrdinalIgnoreCase)>=0);
 }
 public static List<Item> Top(IEnumerable<Item> rows,int limit,Func<Item,long> key,bool asc){
  // Keep a bounded heap when ranking millions of files.
  var a=new List<Item>();Comparison<Item> cmp=(x,y)=>asc?key(y).CompareTo(key(x)):key(x).CompareTo(key(y));
  foreach(Item x in rows){
   if(a.Count<limit){int j=a.Count;a.Add(x);while(j>0&&cmp(a[(j-1)/2],x)>0){a[j]=a[(j-1)/2];j=(j-1)/2;}a[j]=x;}
   else if(cmp(x,a[0])>0){int j=0;while(2*j+1<a.Count){int k=2*j+1;if(k+1<a.Count&&cmp(a[k+1],a[k])<0)k++;if(cmp(a[k],x)>=0)break;a[j]=a[k];j=k;}a[j]=x;}
  }a.Sort((x,y)=>cmp(y,x));return a;
 }
}
class Program {
 static JavaScriptSerializer json=new JavaScriptSerializer{MaxJsonLength=int.MaxValue};
 [STAThread] static int Main(string[] args){
  try{
#if GUI
   Application.EnableVisualStyles();Application.SetCompatibleTextRenderingDefault(false);Application.Run(new Window(args.Length>0?args[0]:@"C:\"));return 0;
#else
   Console.OutputEncoding=new UTF8Encoding(false);if(args.Length>=2&&(args[0]=="scan"||args[0]=="snapshot"||args[0]=="cached")){
    string mode=args.Length>2?args[2]:"children";int limit=args.Length>3?int.Parse(args[3]):50;
    if(!new[]{"children","files","folders","types","skipped"}.Contains(mode)||limit<1||limit>50000)throw new Exception("Invalid mode or limit.");
    var timer=Stopwatch.StartNew();var s=args[0]=="cached"?Cache.Load(args[1]):new Scan(args[1]).Run();if(args[0]=="snapshot" && s.root.name.Length==3)Cache.Save(s);var v=new DriveInfo(s.root.name.Substring(0,1));
    var rows=Scan.Top(s.Rows(mode,s.root,args.Length>4?args[4]:""),limit,x=>x.disk,false);
    Console.WriteLine(json.Serialize(new {elapsedMs=timer.ElapsedMilliseconds,asOf=args[0]=="cached"?Cache.Stamp(args[1]).ToString("s"):DateTime.Now.ToString("s"),root=s.root.Data(),driveUsedBytes=v.TotalSize-v.TotalFreeSpace,skipped=s.errors.Count,hardLinkAliases=s.links,rows=rows.Select(x=>x.Data()).ToArray()}));return 0;
   }
   if(args.Length>=2&&(args[0]=="plan"||args[0]=="recycle")){
    Plan p=new Plan(args[1]);
    if(args[0]=="plan"){Console.WriteLine(json.Serialize(p));return 0;}
    if(args.Length!=3||args[2]!=p.token)throw new Exception("Missing or stale token. Review a new plan.");
    p.Recycle();Cache.Clear(p.path);Console.WriteLine(json.Serialize(new {removedFromOriginalPath=true,p.path}));return 0;
   }
   Console.WriteLine("lens scan|snapshot|cached PATH [children|files|folders|types|skipped] [1-50000] [name-filter]\nlens plan PATH\nlens recycle PATH TOKEN   (Windows confirmation required)");return 0;
#endif
  }catch(Exception e){Console.Error.WriteLine(json.Serialize(new {error=e.Message}));return 1;}
 }
}
class Plan {
 public string path,token; public long logicalBytes;public int files;public bool folder;
 static bool Under(string p,string q){return p.Equals(q,StringComparison.OrdinalIgnoreCase)||p.StartsWith(q.TrimEnd('\\')+"\\",StringComparison.OrdinalIgnoreCase);}
 public Plan(string s){
  path=Scan.Local(s);string drive=Path.GetPathRoot(path);
  if(path.IndexOf('~')>=0||path.Length<=3||Under(Application.ExecutablePath,path)||Under(Environment.CurrentDirectory,path))throw new Exception("Protected location or in use.");
  foreach(string q in new[]{"Windows","Windows.old","Program Files","Program Files (x86)","ProgramData","Recovery","System Volume Information","$Recycle.Bin","Boot","EFI","WindowsApps","WpSystem"})
   if(Under(path,drive+q))throw new Exception("Protected location.");
  foreach(string q in new[]{Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),"Downloads")})
   if(q.Length>0&&Under(q,path))throw new Exception("Protected personal folder.");
  if((File.GetAttributes(path)&FileAttributes.System)!=0)throw new Exception("System item.");
  folder=Directory.Exists(path);
  using(var sha=SHA256.Create())using(var cs=new CryptoStream(Stream.Null,sha,CryptoStreamMode.Write))using(var w=new BinaryWriter(cs)){
   w.Write(path);w.Write(folder);w.Write(File.GetCreationTimeUtc(path).Ticks);w.Write(File.GetLastWriteTimeUtc(path).Ticks);
   if(folder){
    Scan a=new Scan(path).Run();if(a.errors.Count!=0)throw new Exception("Contains inaccessible items or links. Review in Explorer.");
    files=a.root.files;logicalBytes=a.root.size;
    foreach(var x in a.all){w.Write(x.name);w.Write(x.dir);w.Write(x.id);w.Write(x.time);w.Write(x.size);}
   }else{files=1;logicalBytes=new FileInfo(path).Length;}
   w.Write(logicalBytes);w.Flush();cs.FlushFinalBlock();token=BitConverter.ToString(sha.Hash).Replace("-","");
  }
 }
 public void Recycle(){
  if(MessageBox.Show("Move "+(folder?"this folder and all its contents":"this file")+" to the Recycle Bin?\n\n"+path+"\n\n"+files.ToString("N0")+" files   •   "+logicalBytes.ToString("N0")+" logical bytes\n\nCancel any Windows prompt offering permanent deletion.","Storage Lens",MessageBoxButtons.YesNo,MessageBoxIcon.Warning,MessageBoxDefaultButton.Button2)!=DialogResult.Yes)throw new Exception("Cancelled.");
  if(new Plan(path).token!=token)throw new Exception("Contents changed. Review again.");
  Shell.Trash(path);
  if(File.Exists(path)||Directory.Exists(path))throw new Exception("Windows did not remove the item.");
 }
}
class Shell {
 [ComImport,Guid("947AAB5F-0A5C-4C13-B4D6-4BF7836FC9F8"),InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
 interface Ops {
  void Advise();void Unadvise();void SetOperationFlags(uint flags);void SetProgressMessage();void SetProgressDialog();void SetProperties();void SetOwnerWindow();void ApplyPropertiesToItem();void ApplyPropertiesToItems();void RenameItem();void RenameItems();void MoveItem();void MoveItems();void CopyItem();void CopyItems();void DeleteItem(IntPtr item,IntPtr sink);void DeleteItems();void NewItem();void PerformOperations();void GetAnyOperationsAborted([MarshalAs(UnmanagedType.Bool)]out bool aborted);
 }
 [DllImport("shell32.dll",CharSet=CharSet.Unicode,PreserveSig=false)]
 static extern void SHCreateItemFromParsingName(string path,IntPtr ctx,ref Guid iid,out IntPtr item);
 public static void Trash(string path){
  Guid iid=new Guid("43826D1E-E718-42EE-BC55-A1E261C37BFE");IntPtr item;
  SHCreateItemFromParsingName(path,IntPtr.Zero,ref iid,out item);
  Ops op=(Ops)Activator.CreateInstance(Type.GetTypeFromCLSID(new Guid("3AD05575-8857-4850-9277-11B85BDB8E09")));
  try{op.SetOperationFlags(0x80000|0x40|0x4000);op.DeleteItem(item,IntPtr.Zero);op.PerformOperations();bool aborted;op.GetAnyOperationsAborted(out aborted);if(aborted)throw new Exception("Cancelled by Windows.");}
  finally{Marshal.Release(item);Marshal.ReleaseComObject(op);}
 }
}
class Cache {
 static string FileName(string p){return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"StorageLens","v1-"+p[0]+".bin");}
 static void Put(BinaryWriter w,Item a){
  w.Write(a.name);w.Write(a.disk);w.Write(a.size);w.Write(a.time);w.Write(a.id);w.Write(a.issue??"");w.Write(a.dir?a.kids.Count:-1);
  if(a.dir)foreach(var f in a.kids)Put(w,f);
 }
 static readonly char[] bad=Path.GetInvalidFileNameChars(); static Item Get(BinaryReader r,Item parent,int depth){
  if(depth>1000)throw new IOException();
  string n=r.ReadString();long d=r.ReadInt64(),s=r.ReadInt64(),t=r.ReadInt64(),id=r.ReadInt64();string issue=r.ReadString();int c=r.ReadInt32();
  if(parent!=null&&(n.Length==0||n=="."||n==".."||n.IndexOfAny(bad)>=0))throw new IOException();
  Item x=new Item(n,parent,c>=0);x.time=t;x.id=id;if(issue!=""&&issue!="Hard link counted elsewhere")x.issue=issue;
  if(c<0){x.disk=d;x.size=s;}else for(int i=0;i<c;i++)x.kids.Add(Get(r,x,depth+1));return x;
 }
 public static void Save(Scan s){
  string p=FileName(s.root.name);Directory.CreateDirectory(Path.GetDirectoryName(p));string tmp=p+Guid.NewGuid().ToString("N");
  try{using(var w=new BinaryWriter(new BufferedStream(File.Create(tmp),262144))){Put(w,s.root);}
  if(File.Exists(p))File.Replace(tmp,p,null);else File.Move(tmp,p);}finally{if(File.Exists(tmp))File.Delete(tmp);}
 }
 public static DateTime Stamp(string path){return File.GetLastWriteTime(FileName(path));}
 public static void Clear(string path){if(File.Exists(FileName(path)))File.Delete(FileName(path));}
 public static Scan Load(string path){
  var s=new Scan(path);using(var r=new BinaryReader(new BufferedStream(File.OpenRead(FileName(path)),262144))){
   Item x=Get(r,null,0);if(x.name!=s.root.name)throw new IOException();s.root=x;s.Aggregate();return s;
  }
 }
}

#if GUI
class Window:Form {
 sealed class BufferedGrid : DataGridView {
  public BufferedGrid(){DoubleBuffered=true;}
 }
 static readonly string[] Units={"B","KiB","MiB","GiB","TiB"};
 const string PreferenceKey=@"Software\StorageLens";
 Color textColor,muted,surface,header,selection,accent,track;
 SolidBrush shareBrush,trackBrush;
 readonly DataGridView grid=new BufferedGrid();
 readonly TextBox search=new TextBox(),location=new TextBox();
 readonly Panel progressTrack=new Panel(),progressFill=new Panel();
 Label status,summary,folder,detail;
 Button refresh,up,trash,theme,copy,reveal;
 readonly List<Button> tabs=new List<Button>();
 readonly string[] modes={"children","files","folders","types","skipped"};
 string mode="children",extension="",stamp="";
 Scan scan,working;
 Item at;
 List<Item> rows=new List<Item>();
 int sort=1;
 bool asc,busy,dark,rendering,loading;
 volatile int renderVersion;
 long shareTotal;
 double shareProgress=1;
 readonly Stopwatch motion=new Stopwatch(),shareMotion=new Stopwatch();
 readonly System.Windows.Forms.Timer delay=new System.Windows.Forms.Timer{Interval=220};
 readonly System.Windows.Forms.Timer tick=new System.Windows.Forms.Timer{Interval=200};
 readonly System.Windows.Forms.Timer animation=new System.Windows.Forms.Timer{Interval=16};
 bool AllowMotion {get{return SystemInformation.IsMenuAnimationEnabled&&!SystemInformation.HighContrast;}}
 T Place<T>(T c,int x,int y,int w,int h)where T:Control{c.SetBounds(x,y,w,h);Controls.Add(c);return c;}
 Label TextAt(string s,int x,int y,int w,int h,float size,bool bold=false){
  return Place(new Label{Text=s,Font=new Font("Segoe UI",size,bold?FontStyle.Bold:FontStyle.Regular),TextAlign=ContentAlignment.MiddleLeft,AutoEllipsis=true,UseMnemonic=false},x,y,w,h);
 }
 Button Btn(string s,int x,int y,int w,Action act){
  Button b=Place(new Button{Text=s,FlatStyle=FlatStyle.Flat,BackColor=Color.White,Cursor=Cursors.Hand},x,y,w,34);
  b.FlatAppearance.BorderSize=0;b.Click+=delegate{act();};return b;
 }
 void PinRight(Control c){c.Anchor=AnchorStyles.Top|AnchorStyles.Right;}
 void Stretch(Control c){c.Anchor=AnchorStyles.Top|AnchorStyles.Left|AnchorStyles.Right;}
 public Window(string start){
  Text="Storage Lens";Font=new Font("Segoe UI",10);
  string iconPath=Path.Combine(Application.StartupPath,"StorageLens.ico");
  try{if(File.Exists(iconPath))Icon=new Icon(iconPath);}catch(IOException){}catch(ArgumentException){}
  ClientSize=new Size(1100,720);MinimumSize=new Size(1060,600);StartPosition=FormStartPosition.CenterScreen;
  TextAt("Storage Lens",22,12,200,44,20,true);
  int pos=230;
  foreach(var v in DriveInfo.GetDrives().Where(v=>v.DriveType==DriveType.Fixed&&v.IsReady).Take(3)){
   string p=v.Name;Btn(p.Substring(0,2),pos,19,47,()=>Start(p,true));pos+=51;
  }
  Place(location,390,22,350,32);Stretch(location);location.Text=start;
  location.KeyDown+=(o,e)=>{if(e.KeyCode==Keys.Enter){e.SuppressKeyPress=true;Start(location.Text,false);}};
  theme=Btn("Dark",748,18,79,ToggleTheme);PinRight(theme);
  PinRight(Btn("Browse…",835,18,103,delegate{using(var f=new FolderBrowserDialog{ShowNewFolderButton=false})if(f.ShowDialog()==DialogResult.OK)Start(f.SelectedPath,false);}));
  refresh=Btn("Scan now",946,18,130,delegate{if(busy){if(working!=null)working.stop=true;}else Start(location.Text,false);});PinRight(refresh);
  summary=TextAt("Reading storage…",24,68,1050,40,16,true);Stretch(summary);
  status=TextAt("",25,109,1050,28,10);Stretch(status);
  Place(progressTrack,24,138,1052,3);Stretch(progressTrack);
  progressTrack.Controls.Add(progressFill);progressTrack.Visible=false;
  int x=24,i=0;
  foreach(string n in new[]{"Browse","Largest files","Folders","File types","Skipped"}){
   string m=modes[i++];BtnTab(n,x,m);x+=123;
  }
  var sl=TextAt("Search",739,150,65,32,10);PinRight(sl);
  Place(search,805,154,271,30);PinRight(search);search.TextChanged+=delegate{++renderVersion;delay.Stop();delay.Start();};
  delay.Tick+=delegate{delay.Stop();Render();};
  up=Btn("↑  Up",24,197,75,delegate{if(at!=null)Navigate(at.parent??at);});
  folder=TextAt("",110,197,965,34,10,true);Stretch(folder);
  Place(grid,24,241,1052,405);grid.Anchor=AnchorStyles.Left|AnchorStyles.Right|AnchorStyles.Top|AnchorStyles.Bottom;
  grid.ReadOnly=true;grid.AllowUserToAddRows=false;grid.AllowUserToDeleteRows=false;grid.RowHeadersVisible=false;
  grid.SelectionMode=DataGridViewSelectionMode.FullRowSelect;grid.MultiSelect=false;grid.VirtualMode=true;
  grid.BorderStyle=BorderStyle.None;grid.CellBorderStyle=DataGridViewCellBorderStyle.SingleHorizontal;
  grid.EnableHeadersVisualStyles=false;grid.ColumnHeadersBorderStyle=DataGridViewHeaderBorderStyle.None;
  grid.ColumnHeadersHeight=37;grid.RowTemplate.Height=36;
  grid.DefaultCellStyle.Padding=new Padding(6,0,6,0);
  foreach(string header in new[]{"Name","Allocated","Share","Logical","Files","Location / note"}){
   int k=grid.Columns.Add(header,header);var col=grid.Columns[k];col.Width=new[]{275,125,134,119,98,270}[k];
   col.SortMode=DataGridViewColumnSortMode.Programmatic;if(k==5)col.AutoSizeMode=DataGridViewAutoSizeColumnMode.Fill;
  }
  grid.CellValueNeeded+=(o,e)=>{if(e.RowIndex>=rows.Count)return;var a=rows[e.RowIndex];
   switch(e.ColumnIndex){case 0:e.Value=(a.dir&&a.parent!=null?"▸  ":"")+a.name;break;case 1:e.Value=Fmt(a.disk);break;case 3:e.Value=Fmt(a.size);break;case 4:e.Value=a.files.ToString("N0");break;case 5:e.Value=a.issue??(a.parent==null?"":a.parent.path);break;}};
  grid.CellPainting+=PaintBar;
  grid.ColumnHeaderMouseClick+=(o,e)=>{if(e.ColumnIndex==5)return;asc=sort==e.ColumnIndex?!asc:e.ColumnIndex==0;sort=e.ColumnIndex;Render();};
  grid.CellDoubleClick+=(o,e)=>{if(e.RowIndex>=0)Open();};
  grid.KeyDown+=(o,e)=>{if(e.KeyCode==Keys.Enter){e.Handled=true;Open();}if(e.KeyCode==Keys.Back)up.PerformClick();};
  grid.SelectionChanged+=delegate{Details();};
  detail=TextAt("",24,652,664,59,9);detail.Anchor=AnchorStyles.Left|AnchorStyles.Right|AnchorStyles.Bottom;
  copy=Btn("Copy path",698,663,108,delegate{var a=Selected();if(a!=null&&mode!="types")Clipboard.SetText(a.path);});
  reveal=Btn("Show in Explorer",814,663,146,Reveal);
  trash=Btn("Recycle…",968,663,108,Recycle);
  foreach(var b in new[]{copy,reveal,trash})b.Anchor=AnchorStyles.Right|AnchorStyles.Bottom;
  tick.Tick+=delegate{if(working!=null)status.Text="Scanning   "+working.count.ToString("N0")+" entries   /   "+working.folders.ToString("N0")+" folders";};
  animation.Tick+=delegate{Animate();};
  ApplyTheme(ReadTheme());
  Details();
  Shown+=delegate{Start(start,true);};
  FormClosing+=delegate{++renderVersion;if(working!=null)working.stop=true;};
 }
 void BtnTab(string n,int x,string m){tabs.Add(Btn(n,x,148,119,delegate{mode=m;extension="";search.Clear();sort=1;asc=false;Render();}));}
 static string Fmt(long b){double f=b;int k=0;while(f>=1024&&k<4){f/=1024;k++;}return f.ToString(k==0?"N0":"N2")+" "+Units[k];}
 static bool ReadTheme(){
  try {
   object preference=Microsoft.Win32.Registry.GetValue(@"HKEY_CURRENT_USER\"+PreferenceKey,"Dark",null);
   if(preference is int)return (int)preference!=0;
   object windowsTheme=Microsoft.Win32.Registry.GetValue(
    @"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize","AppsUseLightTheme",1);
   return windowsTheme is int&&(int)windowsTheme==0;
  }catch(System.Security.SecurityException){return false;}
 }
 void ToggleTheme(){
  ApplyTheme(!dark);
  try{
   using(var key=Microsoft.Win32.Registry.CurrentUser.CreateSubKey(PreferenceKey))
    key.SetValue("Dark",dark?1:0);
  }catch(IOException){}catch(UnauthorizedAccessException){}catch(System.Security.SecurityException){}
 }
 void ApplyTheme(bool useDark){
  dark=useDark;
  BackColor=dark?Color.FromArgb(17,23,32):Color.FromArgb(242,246,249);
  surface=dark?Color.FromArgb(25,34,46):Color.White;
  textColor=dark?Color.FromArgb(234,242,250):Color.FromArgb(23,38,59);
  muted=dark?Color.FromArgb(169,189,209):Color.FromArgb(81,99,118);
  header=dark?Color.FromArgb(32,45,62):Color.FromArgb(23,38,59);
  selection=dark?Color.FromArgb(32,64,70):Color.FromArgb(211,240,237);
  accent=dark?Color.FromArgb(95,221,200):Color.FromArgb(0,113,106);
  track=dark?Color.FromArgb(59,77,95):Color.FromArgb(217,227,233);
  ForeColor=textColor;
  status.ForeColor=detail.ForeColor=muted;
  theme.Text=dark?"Light":"Dark";
  foreach(var input in new[]{location,search}){
   input.BackColor=surface;input.ForeColor=textColor;input.BorderStyle=BorderStyle.FixedSingle;
  }
  foreach(Button button in Controls.OfType<Button>()){
   button.BackColor=surface;button.ForeColor=textColor;
   button.FlatAppearance.MouseOverBackColor=selection;
   button.FlatAppearance.MouseDownBackColor=track;
  }
  trash.ForeColor=dark?Color.LightSalmon:Color.Firebrick;
  refresh.BackColor=accent;refresh.ForeColor=dark?BackColor:Color.White;
  refresh.FlatAppearance.MouseOverBackColor=dark?Color.FromArgb(125,235,216):Color.FromArgb(0,94,89);
  grid.BackgroundColor=surface;grid.GridColor=BackColor;
  grid.DefaultCellStyle.BackColor=surface;grid.DefaultCellStyle.ForeColor=textColor;
  grid.DefaultCellStyle.SelectionBackColor=selection;grid.DefaultCellStyle.SelectionForeColor=textColor;
  grid.ColumnHeadersDefaultCellStyle.BackColor=header;
  grid.ColumnHeadersDefaultCellStyle.SelectionBackColor=header;
  grid.ColumnHeadersDefaultCellStyle.ForeColor=Color.White;
  grid.ColumnHeadersDefaultCellStyle.SelectionForeColor=Color.White;
  progressTrack.BackColor=track;progressFill.BackColor=accent;
  if(shareBrush!=null)shareBrush.Dispose();
  if(trackBrush!=null)trackBrush.Dispose();
  shareBrush=new SolidBrush(accent);trackBrush=new SolidBrush(track);
  StyleTabs();
  grid.Invalidate();
 }
 void StyleTabs(){
  for(int i=0;i<tabs.Count;i++){
   bool selected=modes[i]==mode;
   tabs[i].BackColor=selected?header:surface;
   tabs[i].ForeColor=selected?Color.White:textColor;
  }
 }
 void SetLoading(bool active){
  loading=active;
  progressTrack.Visible=active;
  if(active){motion.Restart();Animate();if(AllowMotion)animation.Start();}
  else{motion.Stop();if(!shareMotion.IsRunning)animation.Stop();}
 }
 void Animate(){
  if(loading){
   int width=Math.Max(1,progressTrack.ClientSize.Width);
   int segment=Math.Max(20,width/5);
   int left=AllowMotion?(int)((width+segment)*(motion.ElapsedMilliseconds%1250)/1250.0)-segment:0;
   progressFill.SetBounds(left,0,segment,progressTrack.Height);
  }
  if(shareMotion.IsRunning){
   double elapsed=Math.Min(1,shareMotion.ElapsedMilliseconds/190.0);
   shareProgress=1-Math.Pow(1-elapsed,3);
   if(elapsed==1)shareMotion.Stop();
   var column=grid.GetColumnDisplayRectangle(2,true);
   if(column.Width>0)grid.Invalidate(column,false);
  }
  if((!loading||!AllowMotion)&&!shareMotion.IsRunning)animation.Stop();
 }
 void PaintBar(object o,DataGridViewCellPaintingEventArgs e){
  if(e.RowIndex<0||e.ColumnIndex!=2||e.RowIndex>=rows.Count)return;
  e.PaintBackground(e.CellBounds,true);
  var b=e.CellBounds;
  double fraction=Math.Min(1,Math.Max(0,rows[e.RowIndex].disk/(double)Math.Max(1,shareTotal)));
  e.Graphics.FillRectangle(trackBrush,b.X+6,b.Y+15,60,6);
  e.Graphics.FillRectangle(shareBrush,b.X+6,b.Y+15,(int)(60*fraction*shareProgress),6);
  TextRenderer.DrawText(e.Graphics,fraction.ToString("0.#%"),Font,new Rectangle(b.X+68,b.Y,64,b.Height),
   textColor,TextFormatFlags.VerticalCenter|TextFormatFlags.Right);
  e.Handled=true;
 }
 protected override void Dispose(bool disposing){
  if(disposing){
   animation.Dispose();delay.Dispose();tick.Dispose();
   if(shareBrush!=null)shareBrush.Dispose();
   if(trackBrush!=null)trackBrush.Dispose();
  }
  base.Dispose(disposing);
 }
 async void Start(string p,bool cached){
  if(busy)return;
  try{
   p=Scan.Local(p);if(!Directory.Exists(p))throw new Exception("Folder not found.");
   busy=true;location.Text=p;location.Enabled=false;refresh.Text="Stop";trash.Enabled=false;
   status.Text=cached?"Opening last scan…":"Starting scan…";tick.Start();SetLoading(true);
   Scan next=null;string note="";
   if(cached&&p.Length==3&&Cache.Stamp(p).Year>2000){
    try{stamp="Saved "+Cache.Stamp(p).ToString("g");next=await Task.Run(()=>Cache.Load(p));}catch{next=null;}
   }
   if(next==null){
    working=new Scan(p);next=await Task.Run(()=>working.Run());
    stamp="Scanned "+DateTime.Now.ToString("g")+" in "+(next.ms/1000.0).ToString("0.0")+"s";
    if(p.Length==3&&next.root.issue==null){status.Text="Saving local index…";tick.Stop();try{await Task.Run(()=>Cache.Save(next));}catch{note="   •   Index save failed";}}
   }
   scan=next;at=scan.root;var v=new DriveInfo(p.Substring(0,1));long used=v.TotalSize-v.TotalFreeSpace;
   summary.Text=Fmt(at.disk)+" scanned    /    "+at.files.ToString("N0")+" files      ·      "+Fmt(used)+" used on "+p.Substring(0,2)+"      ·      "+Fmt(v.TotalFreeSpace)+" free";
   status.Text=stamp+"   •   "+scan.errors.Count.ToString("N0")+" skipped   •   "+scan.links.ToString("N0")+" hard-link aliases"+(p.Length==3?"   •   "+Fmt(Math.Abs(used-at.disk))+" difference from drive usage":"")+note;
   Navigate(at);
  }catch(Exception e){status.Text=(scan==null?"":"Previous results retained. ")+e.Message;if(scan!=null)location.Text=scan.root.name;}
  finally{if(!IsDisposed){tick.Stop();SetLoading(false);busy=false;working=null;refresh.Text="Scan now";location.Enabled=true;Details();}}
 }
 void Navigate(Item d){at=d;mode="children";extension="";search.Clear();sort=1;asc=false;Render();}
 IEnumerable<Item> MatchingRows(Scan view,Item current,string viewMode,string query,string type,int version){
  foreach(Item item in view.Rows(viewMode,current,"")){
   if(version!=renderVersion)yield break;
   if(query.Length>0&&item.name.IndexOf(query,StringComparison.OrdinalIgnoreCase)<0)continue;
   if(type.Length>0){
    int dot=item.name.LastIndexOf('.');
    if(!(dot<=0?"(no extension)":item.name.Substring(dot)).Equals(type,StringComparison.OrdinalIgnoreCase))continue;
   }
   yield return item;
  }
 }
 async void Render(){
  if(scan==null)return;
  delay.Stop();
  StyleTabs();
  ++renderVersion;
  if(rendering)return;
  rendering=true;
  Details();
  try{
   while(!IsDisposed){
    int version=renderVersion;
    Scan view=scan;Item current=at;
    string viewMode=mode,query=search.Text,type=extension;
    int column=sort;bool ascending=asc;
    bool local=viewMode=="children"&&query.Length==0;
    int limit=local?Math.Max(1,current.kids.Count):5000;
    List<Item> result=await Task.Run(()=>{
     IEnumerable<Item> matches=MatchingRows(view,current,viewMode,query,type,version);
     if(column==0){
      StringComparer comparer=StringComparer.OrdinalIgnoreCase;
      return (ascending?matches.OrderBy(item=>item.name,comparer):matches.OrderByDescending(item=>item.name,comparer)).Take(limit).ToList();
     }
     return Scan.Top(matches,limit,item=>column==3?item.size:column==4?item.files:item.disk,ascending);
    });
    if(IsDisposed)return;
    if(version!=renderVersion){
     if(delay.Enabled)return;
     continue;
    }
    grid.RowCount=0;
    rows=result;
    shareTotal=local?current.disk:view.root.disk;
    folder.Text=(local?current.path:view.root.name+"   /   "+(type!=""?type:query!=""?"Search results":tabs[Array.IndexOf(modes,viewMode)].Text))
     +"     ·     "+rows.Count.ToString("N0")+(rows.Count==5000&&!local?" shown (limit)":" items");
    up.Enabled=current.parent!=null||!local;
    shareProgress=AllowMotion&&rows.Count>0?0:1;
    if(shareProgress==0){shareMotion.Restart();animation.Start();}
    else shareMotion.Stop();
    grid.RowCount=rows.Count;
    foreach(DataGridViewColumn c in grid.Columns)
     c.HeaderCell.SortGlyphDirection=c.Index==column?(ascending?SortOrder.Ascending:SortOrder.Descending):SortOrder.None;
    grid.ClearSelection();grid.Invalidate();
    break;
   }
  }finally{
   rendering=false;
   if(!IsDisposed)Details();
  }
 }
 Item Selected(){return !rendering&&grid.CurrentCell!=null&&grid.CurrentCell.Selected&&grid.CurrentCell.RowIndex<rows.Count?rows[grid.CurrentCell.RowIndex]:null;}
 void Details(){
  if(detail==null)return;var a=Selected();
  copy.Enabled=reveal.Enabled=a!=null&&mode!="types";
  trash.Enabled=!busy&&a!=null&&a.parent!=null&&a.issue==null;
  detail.Text=a==null?"Double-click a folder or file type to explore. Search matches names across the scan.":a.path+"\n"+a.disk.ToString("N0")+" allocated bytes   /   "+a.size.ToString("N0")+" logical bytes   "+a.issue;
 }
 void Reveal(){var a=Selected();if(a!=null&&mode!="types")try{Process.Start("explorer.exe","/select,\""+a.path+"\"");}catch(Exception ex){MessageBox.Show(ex.Message);}}
 void Open(){var a=Selected();if(a==null)return;if(mode=="types"){extension=a.name;mode="files";search.Clear();Render();}else if(a.dir&&a.issue==null)Navigate(a);else Reveal();}
 async void Recycle(){
  var a=Selected();if(a==null||busy||a.parent==null||a.issue!=null)return;
  busy=true;trash.Enabled=false;refresh.Enabled=false;bool done=false;
  try{
   var p=await Task.Run(()=>new Plan(a.path));
   if(p.folder!=a.dir||p.logicalBytes!=a.size||p.files!=a.files||File.GetLastWriteTimeUtc(a.path).ToFileTimeUtc()!=a.time)throw new Exception("Item changed. Scan again first.");
   p.Recycle();done=true;Cache.Clear(a.path);
  }catch(Exception e){MessageBox.Show(this,e.Message,"Storage Lens");}
  finally{busy=false;refresh.Enabled=true;Details();}
  if(done)Start(scan.root.name,false);
 }
}
#endif


