// MediaPlayer, that Darling does not have: who plays music tells what is on, and takes orders from the keys of the
// keyboard. Here there is nobody to tell, and no order comes.
typedef signed char BOOL;
typedef struct { double width, height; } Size;
__attribute__((objc_root_class)) @interface NSObject { id isa; }
+ (id)new;
- (id)init;
- (id)retain;
- (void)release;
@end
@interface NSString : NSObject @end
__attribute__((visibility("hidden"))) void *_objc_empty_cache[2];

#define NAME(name, value) NSString *const name = value
NAME(MPMediaItemPropertyAlbumArtist, @"albumArtist");
NAME(MPMediaItemPropertyAlbumTitle, @"albumTitle");
NAME(MPMediaItemPropertyAlbumTrackCount, @"albumTrackCount");
NAME(MPMediaItemPropertyAlbumTrackNumber, @"albumTrackNumber");
NAME(MPMediaItemPropertyArtist, @"artist");
NAME(MPMediaItemPropertyArtwork, @"artwork");
NAME(MPMediaItemPropertyComposer, @"composer");
NAME(MPMediaItemPropertyGenre, @"genre");
NAME(MPMediaItemPropertyMediaType, @"mediaType");
NAME(MPMediaItemPropertyPersistentID, @"persistentID");
NAME(MPMediaItemPropertyPlaybackDuration, @"playbackDuration");
NAME(MPMediaItemPropertyTitle, @"title");
NAME(MPNowPlayingInfoPropertyDefaultPlaybackRate, @"MPNowPlayingInfoPropertyDefaultPlaybackRate");
NAME(MPNowPlayingInfoPropertyElapsedPlaybackTime, @"MPNowPlayingInfoPropertyElapsedPlaybackTime");
NAME(MPNowPlayingInfoPropertyIsLiveStream, @"MPNowPlayingInfoPropertyIsLiveStream");
NAME(MPNowPlayingInfoPropertyMediaType, @"MPNowPlayingInfoPropertyMediaType");
NAME(MPNowPlayingInfoPropertyPlaybackQueueCount, @"MPNowPlayingInfoPropertyPlaybackQueueCount");
NAME(MPNowPlayingInfoPropertyPlaybackQueueIndex, @"MPNowPlayingInfoPropertyPlaybackQueueIndex");
NAME(MPNowPlayingInfoPropertyPlaybackRate, @"MPNowPlayingInfoPropertyPlaybackRate");

@interface MPNowPlayingInfoCenter : NSObject { id info; unsigned long state; } @end
@implementation MPNowPlayingInfoCenter
+ (id)defaultCenter { static id one; return one ? one : (one = [self new]); }
- (id)nowPlayingInfo { return info; }
- (void)setNowPlayingInfo:(id)new { [new retain]; [info release]; info = new; }
- (unsigned long)playbackState { return state; }
- (void)setPlaybackState:(unsigned long)new { state = new; }
@end

@interface MPMediaItemArtwork : NSObject { Size size; } @end
@implementation MPMediaItemArtwork
- (id)initWithBoundsSize:(Size)of requestHandler:(id)handler { if ((self = [self init])) size = of; return self; }
- (Size)bounds { return size; }
- (id)imageWithSize:(Size)of { return 0; }
@end

@interface MPRemoteCommand : NSObject { BOOL off; } @end
@implementation MPRemoteCommand
- (BOOL)isEnabled { return !off; }
- (void)setEnabled:(BOOL)on { off = !on; }
- (void)addTarget:(id)who action:(SEL)what { }
- (id)addTargetWithHandler:(id)handler { return self; }
- (void)removeTarget:(id)who { }
- (void)removeTarget:(id)who action:(SEL)what { }
- (void)setPreferredIntervals:(id)them { }
- (void)setSupportedPlaybackRates:(id)them { }
@end
@interface MPChangePlaybackPositionCommand : MPRemoteCommand @end
@implementation MPChangePlaybackPositionCommand @end
@interface MPChangePlaybackRateCommand : MPRemoteCommand @end
@implementation MPChangePlaybackRateCommand @end
@interface MPSkipIntervalCommand : MPRemoteCommand @end
@implementation MPSkipIntervalCommand @end

@interface MPRemoteCommandCenter : NSObject @end
@implementation MPRemoteCommandCenter
+ (id)sharedCommandCenter { static id one; return one ? one : (one = [self new]); }
#define COMMAND(name, kind) - (id)name { static id one; return one ? one : (one = [kind new]); }
COMMAND(playCommand, MPRemoteCommand)
COMMAND(pauseCommand, MPRemoteCommand)
COMMAND(stopCommand, MPRemoteCommand)
COMMAND(togglePlayPauseCommand, MPRemoteCommand)
COMMAND(nextTrackCommand, MPRemoteCommand)
COMMAND(previousTrackCommand, MPRemoteCommand)
COMMAND(seekForwardCommand, MPRemoteCommand)
COMMAND(seekBackwardCommand, MPRemoteCommand)
COMMAND(changeRepeatModeCommand, MPRemoteCommand)
COMMAND(changeShuffleModeCommand, MPRemoteCommand)
COMMAND(ratingCommand, MPRemoteCommand)
COMMAND(likeCommand, MPRemoteCommand)
COMMAND(dislikeCommand, MPRemoteCommand)
COMMAND(bookmarkCommand, MPRemoteCommand)
COMMAND(skipForwardCommand, MPSkipIntervalCommand)
COMMAND(skipBackwardCommand, MPSkipIntervalCommand)
COMMAND(changePlaybackRateCommand, MPChangePlaybackRateCommand)
COMMAND(changePlaybackPositionCommand, MPChangePlaybackPositionCommand)
@end
